use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{auth::AuthMode, storage::StorageMode};

#[derive(Deserialize, Serialize)]
pub struct Config {
    /// The URL of the Git repository containing the registry's package index.
    pub index_url: Url,

    /// The token that should be used by the registry to communicate with
    /// GitHub. If not specified, will try to use the machine's Git credential
    /// helper.
    pub github_token: Option<String>,

    /// A private key, in OpenSSH or PEM form, that the registry clones and
    /// pushes the index with over SSH, such as a GitHub deploy key with write
    /// access to the index alone. `index_url` must then be an `ssh://` URL.
    #[serde(default)]
    pub index_ssh_key: Option<String>,

    /// With the `aws-secrets` feature: the ARN of an AWS Secrets Manager
    /// secret whose string is that key, read once at startup.
    #[serde(default)]
    pub index_ssh_key_secret: Option<String>,

    /// The SHA-256 fingerprints (`SHA256:...`, as `ssh-keygen -lf` prints
    /// them) the index's SSH host key must match. Defaults to GitHub's
    /// published keys.
    #[serde(default)]
    pub index_ssh_fingerprints: Option<Vec<String>>,

    /// What kind of authentication is required to access endpoints.
    pub auth: AuthMode,

    /// Which storage backend to use.
    pub storage: StorageMode,

    /// The minimum wally cli version required to publish to the registry
    pub minimum_wally_version: Option<Version>,
}
