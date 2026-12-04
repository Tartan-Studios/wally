//! Defines storage of authentication information when interacting with
//! registries.

use std::collections::HashMap;
use std::env;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use toml_edit::{Document, Item, table, value};
use url::Url;

/// When set, Wally reads its auth config from this variable instead of
/// `~/.wally/auth.toml`. It holds a TOML document in the same format, so a
/// tool that mints short-lived tokens can hand them to Wally without writing
/// them to disk.
pub const AUTH_VARIABLE: &str = "WALLY_AUTH_CONFIG";

const DEFAULT_AUTH_TOML: &str = r#"
# This is where Wally stores details for authenticating with registries.
# It can be updated using `wally login` and `wally logout`.

[tokens]

"#;

#[derive(Serialize, Deserialize)]
pub struct AuthStore {
    /// Bearer tokens sent to a registry's API, keyed by its API URL. They
    /// authenticate publishing and, on a registry that requires it, reading.
    #[serde(default)]
    pub tokens: HashMap<String, String>,

    /// Tokens for cloning and fetching a private index over HTTPS, keyed by
    /// the index URL a manifest's `registry` names. A token is only ever
    /// offered to the index it is keyed by.
    #[serde(default, rename = "index-tokens")]
    pub index_tokens: HashMap<String, String>,
}

impl AuthStore {
    pub fn load() -> anyhow::Result<Self> {
        if let Some(contents) = env::var_os(AUTH_VARIABLE).filter(|value| !value.is_empty()) {
            let contents = contents
                .into_string()
                .map_err(|_| anyhow::format_err!("{} is not valid UTF-8", AUTH_VARIABLE))?;
            return Self::parse(&contents)
                .with_context(|| format!("{} is not a valid Wally auth config", AUTH_VARIABLE));
        }

        let path = file_path()?;
        let contents = Self::contents(&path)?;

        Self::parse(&contents).with_context(|| {
            format!(
                "Malformed Wally auth config file. Try deleting {}",
                path.display()
            )
        })
    }

    pub fn parse(contents: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(contents)?)
    }

    /// Simplifies the usecase of AuthStore::load()?.tokens.get(key)
    /// If multiple tokens are needed you should use AuthStore::load()?.tokens instead
    pub fn get_token(key: &str) -> anyhow::Result<Option<String>> {
        Ok(Self::load()?.token_for(key))
    }

    /// The API token for a registry's API URL. A trailing slash on either
    /// side is ignored, since `Url` adds one to a bare origin.
    pub fn token_for(&self, api: &str) -> Option<String> {
        find(&self.tokens, api)
    }

    /// The token for cloning and fetching the index at this URL, if any.
    pub fn index_token(index_url: &Url) -> anyhow::Result<Option<String>> {
        Ok(Self::load()?.index_token_for(index_url))
    }

    pub fn index_token_for(&self, index_url: &Url) -> Option<String> {
        find(&self.index_tokens, index_url.as_str())
    }

    pub fn set_token(key: &str, token: Option<&str>) -> anyhow::Result<()> {
        let path = file_path()?;
        let contents = Self::contents(&path)?;

        let mut auth: Document = contents.parse().unwrap();

        if !auth.as_table_mut().contains_table("tokens") {
            auth["tokens"] = table();
        }

        let tokens = auth.as_table_mut().entry("tokens");

        if let Some(token) = token {
            tokens[key] = value(token);
        } else {
            tokens[key] = Item::None;
        }

        fs_err::create_dir_all(path.parent().unwrap())?;
        fs_err::write(&path, auth.to_string())?;

        Ok(())
    }

    fn contents(path: &Path) -> anyhow::Result<String> {
        match fs_err::read_to_string(&path) {
            Ok(contents) => Ok(contents),
            Err(err) => {
                if err.kind() == io::ErrorKind::NotFound {
                    Ok(DEFAULT_AUTH_TOML.to_owned())
                } else {
                    return Err(err.into());
                }
            }
        }
    }
}

fn normalized(url: &str) -> &str {
    url.trim_end_matches('/')
}

fn find(tokens: &HashMap<String, String>, url: &str) -> Option<String> {
    let wanted = normalized(url);
    if wanted.is_empty() {
        return None;
    }
    tokens
        .iter()
        .find(|(key, _)| normalized(key) == wanted)
        .map(|(_, token)| token.clone())
}

fn file_path() -> anyhow::Result<PathBuf> {
    let mut path = dirs::home_dir().context("Failed to find home directory")?;
    path.push(".wally");
    path.push("auth.toml");
    Ok(path)
}

#[cfg(test)]
mod test {
    use super::*;

    const AUTH: &str = r#"
[tokens]
"https://registry.example/" = "api-token"

[index-tokens]
"https://github.com/example/private-index" = "index-token"
"#;

    #[test]
    fn tokens_match_with_or_without_a_trailing_slash() {
        let store = AuthStore::parse(AUTH).unwrap();
        assert_eq!(
            store.token_for("https://registry.example/").as_deref(),
            Some("api-token")
        );
        assert_eq!(
            store.token_for("https://registry.example").as_deref(),
            Some("api-token")
        );
        assert_eq!(store.token_for("https://registry.example/v1"), None);
        assert_eq!(store.token_for("https://other.example/"), None);
    }

    #[test]
    fn index_tokens_go_only_to_their_own_index() {
        let store = AuthStore::parse(AUTH).unwrap();
        let private = Url::parse("https://github.com/example/private-index").unwrap();
        let public = Url::parse("https://github.com/UpliftGames/wally-index").unwrap();
        let prefix = Url::parse("https://github.com/example/private-index-2").unwrap();
        assert_eq!(
            store.index_token_for(&private).as_deref(),
            Some("index-token")
        );
        assert_eq!(store.index_token_for(&public), None);
        assert_eq!(store.index_token_for(&prefix), None);
    }

    #[test]
    fn a_config_without_index_tokens_still_parses() {
        let store = AuthStore::parse("[tokens]\n").unwrap();
        assert!(store.tokens.is_empty());
        assert!(store.index_tokens.is_empty());
        let empty = AuthStore::parse("").unwrap();
        assert!(empty.tokens.is_empty());
    }
}
