use std::{collections::HashMap, fmt};

use anyhow::{anyhow, format_err};
use constant_time_eq::constant_time_eq;
use libwally::{package_id::PackageId, package_index::PackageIndex};
use reqwest::{Client, StatusCode};
use rocket::{
    Request, State,
    http::Status,
    request::{FromRequest, Outcome},
};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::jwt::{self, JwtAuth, PUBLISH_SCOPE, READ_SCOPE, Refusal};
use crate::{config::Config, error::ApiErrorStatus};

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "kebab-case")]
pub enum AuthMode {
    ApiKey(String),
    DoubleApiKey {
        read: Option<String>,
        write: String,
    },
    GithubOAuth {
        #[serde(rename = "client-id")]
        client_id: String,
        #[serde(rename = "client-secret")]
        client_secret: String,
    },
    /// Short-lived ES256 tokens from a trusted issuer. Every read route needs
    /// a token with the `wally:read` scope and publishing needs
    /// `wally:publish`.
    Jwt(JwtAuth),
    Unauthenticated,
}

#[derive(Deserialize)]
pub struct GithubInfo {
    login: String,
    id: u64,
}

impl GithubInfo {
    pub fn login(&self) -> &str {
        &self.login
    }

    pub fn id(&self) -> &u64 {
        &self.id
    }
}

#[derive(Deserialize)]
#[allow(unused)] // Variables are (currently) not accessed but ensure they are present during json parsing
struct ValidatedGithubApp {
    client_id: String,
}

#[derive(Deserialize)]
#[allow(unused)] // Variables are (currently) not accessed but ensure they are present during json parsing
struct ValidatedGithubInfo {
    id: u64,
    app: ValidatedGithubApp,
}

impl fmt::Debug for AuthMode {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        match self {
            AuthMode::ApiKey(_) => write!(formatter, "API key"),
            AuthMode::DoubleApiKey { .. } => write!(formatter, "double API key"),
            AuthMode::GithubOAuth { .. } => write!(formatter, "Github OAuth"),
            AuthMode::Jwt(auth) => write!(formatter, "JWT from {}", auth.issuer),
            AuthMode::Unauthenticated => write!(formatter, "no authentication"),
        }
    }
}

fn match_api_key<T>(request: &Request<'_>, key: &str, result: T) -> Outcome<T, Error> {
    let input_api_key: String = match request.headers().get_one("authorization") {
        Some(key) if key.starts_with("Bearer ") => (key[6..].trim()).to_owned(),
        _ => {
            return format_err!("API key required")
                .status(Status::Unauthorized)
                .into();
        }
    };

    if constant_time_eq(key.as_bytes(), input_api_key.as_bytes()) {
        Outcome::Success(result)
    } else {
        format_err!("Invalid API key for read access")
            .status(Status::Unauthorized)
            .into()
    }
}

fn bearer_token(request: &Request<'_>) -> Option<String> {
    match request.headers().get_one("authorization") {
        Some(key) if key.starts_with("Bearer ") => Some(key[7..].trim().to_owned()),
        _ => None,
    }
}

fn verify_jwt(
    request: &Request<'_>,
    auth: &JwtAuth,
    scope: &'static str,
) -> Result<jwt::Verified, Error> {
    let Some(token) = bearer_token(request) else {
        return Err(format_err!("a registry token is required").status(Status::Unauthorized));
    };
    auth.verify(&token, scope, jwt::now())
        .map_err(|refusal| match refusal {
            Refusal::MissingScope(_) => format_err!("{}", refusal).status(Status::Forbidden),
            _ => format_err!("{}", refusal).status(Status::Unauthorized),
        })
}

async fn verify_github_token(
    request: &Request<'_>,
    client_id: &str,
    client_secret: &str,
) -> Outcome<WriteAccess, Error> {
    let token: String = match request.headers().get_one("authorization") {
        Some(key) if key.starts_with("Bearer ") => (key[6..].trim()).to_owned(),
        _ => {
            return format_err!("Github auth required")
                .status(Status::Unauthorized)
                .into();
        }
    };

    let client = Client::new();
    let response = client
        .get("https://api.github.com/user")
        .header("accept", "application/json")
        .header("user-agent", "wally")
        .bearer_auth(&token)
        .send()
        .await;

    let github_info = match response {
        Err(err) => {
            return format_err!(err).status(Status::InternalServerError).into();
        }
        Ok(response) => match response.json::<GithubInfo>().await {
            Err(err) => {
                return format_err!("Github auth failed: {}", err)
                    .status(Status::Unauthorized)
                    .into();
            }
            Ok(github_info) => github_info,
        },
    };

    let mut body = HashMap::new();
    body.insert("access_token", &token);

    let response = client
        .post(format!(
            "https://api.github.com/applications/{}/token",
            client_id
        ))
        .header("accept", "application/json")
        .header("user-agent", "wally")
        .basic_auth(client_id, Some(client_secret))
        .json(&body)
        .send()
        .await;

    let validated_github_info = match response {
        Err(err) => {
            return format_err!(err).status(Status::InternalServerError).into();
        }
        Ok(response) => {
            // If a code 422 (unprocessable entity) is returned, it's a sign of
            // auth failure. Otherwise, we don't know what happened!
            // https://docs.github.com/en/rest/apps/oauth-applications#check-a-token--status-codes
            match response.status() {
                StatusCode::OK => response.json::<ValidatedGithubInfo>().await,
                StatusCode::UNPROCESSABLE_ENTITY => {
                    return anyhow!("GitHub auth was invalid")
                        .status(Status::Unauthorized)
                        .into();
                }
                status => {
                    return format_err!("Github auth failed because: {}", status)
                        .status(Status::UnprocessableEntity)
                        .into();
                }
            }
        }
    };

    match validated_github_info {
        Err(err) => format_err!("Github auth failed: {}", err)
            .status(Status::Unauthorized)
            .into(),
        Ok(_) => Outcome::Success(WriteAccess::Github(github_info)),
    }
}

pub enum ReadAccess {
    Public,
    ApiKey,
    Token,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ReadAccess {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Error> {
        let config = request
            .guard::<&State<Config>>()
            .await
            .expect("AuthMode was not configured");

        match &config.auth {
            AuthMode::Unauthenticated => Outcome::Success(ReadAccess::Public),
            AuthMode::GithubOAuth { .. } => Outcome::Success(ReadAccess::Public),
            AuthMode::ApiKey(key) => match_api_key(request, key, ReadAccess::ApiKey),
            AuthMode::DoubleApiKey { read, .. } => match read {
                None => Outcome::Success(ReadAccess::Public),
                Some(key) => match_api_key(request, key, ReadAccess::ApiKey),
            },
            AuthMode::Jwt(auth) => match verify_jwt(request, auth, READ_SCOPE) {
                Ok(_) => Outcome::Success(ReadAccess::Token),
                Err(error) => error.into(),
            },
        }
    }
}

pub enum WriteAccess {
    ApiKey,
    Github(GithubInfo),
    Token { subject: String },
}

impl WriteAccess {
    pub fn can_write_package(
        &self,
        package_id: &PackageId,
        index: &PackageIndex,
    ) -> anyhow::Result<bool> {
        let scope = package_id.name().scope();

        let has_permission = match self {
            WriteAccess::ApiKey => true,
            // The issuer decides who may publish; the token carries no scopes
            // of the package kind, so it may publish to any of them.
            WriteAccess::Token { .. } => true,
            WriteAccess::Github(github_info) => {
                match index.is_scope_owner(scope, github_info.id())? {
                    true => true,
                    // Only grant write access if the username matches the scope AND the scope has no existing owners
                    false => {
                        github_info.login().to_lowercase() == scope
                            && index.get_scope_owners(scope)?.is_empty()
                    }
                }
            }
        };

        Ok(has_permission)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for WriteAccess {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Error> {
        let config = request
            .guard::<&State<Config>>()
            .await
            .expect("AuthMode was not configured");

        match &config.auth {
            AuthMode::Unauthenticated => format_err!("Invalid API key for write access")
                .status(Status::Unauthorized)
                .into(),
            AuthMode::ApiKey(key) => match_api_key(request, key, WriteAccess::ApiKey),
            AuthMode::DoubleApiKey { write, .. } => {
                match_api_key(request, write, WriteAccess::ApiKey)
            }
            AuthMode::GithubOAuth {
                client_id,
                client_secret,
            } => verify_github_token(request, client_id, client_secret).await,
            AuthMode::Jwt(auth) => match verify_jwt(request, auth, PUBLISH_SCOPE) {
                Ok(verified) => Outcome::Success(WriteAccess::Token {
                    subject: verified.subject,
                }),
                Err(error) => error.into(),
            },
        }
    }
}
