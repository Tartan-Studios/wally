//! Contains helpers for wrangling git2.
//!
//! A good source of ideas for how we should be interacting with Git is
//! contained in Cargo's `git/utils.rs`:
//! https://github.com/rust-lang/cargo/blob/master/src/cargo/sources/git/utils.rs

use std::io;
use std::path::Path;

use anyhow::{Context, bail, format_err};
use git2::build::RepoBuilder;
use git2::{
    CertificateCheckStatus, Cred, CredentialType, FetchOptions, RemoteCallbacks, Repository,
    RepositoryInitOptions,
};
use url::Url;
use walkdir::WalkDir;

/// GitHub's published SSH host key fingerprints, from
/// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
pub const GITHUB_SSH_FINGERPRINTS: &[&str] = &[
    "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
    "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
    "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
];

/// How to authenticate to an index's Git remote.
#[derive(Clone, Default)]
pub enum GitCredentials {
    /// The machine's own Git configuration: its credential helper over HTTPS
    /// or its SSH agent.
    #[default]
    Default,

    /// A token, such as a GitHub access token, offered over HTTPS.
    Token(String),

    /// A private key in OpenSSH or PEM form, offered over SSH. The remote's
    /// host key must match one of `host_fingerprints`, `SHA256:` followed by
    /// the unpadded base64 of the key's SHA-256, as `ssh-keygen -lf` prints.
    SshKey {
        private_key: String,
        host_fingerprints: Vec<String>,
    },
}

impl GitCredentials {
    /// An SSH key for an index on GitHub, checked against GitHub's published
    /// host keys.
    pub fn github_ssh_key(private_key: String) -> Self {
        Self::SshKey {
            private_key,
            host_fingerprints: GITHUB_SSH_FINGERPRINTS
                .iter()
                .map(|fingerprint| fingerprint.to_string())
                .collect(),
        }
    }
}

impl From<Option<String>> for GitCredentials {
    fn from(token: Option<String>) -> Self {
        match token {
            Some(token) => Self::Token(token),
            None => Self::Default,
        }
    }
}

impl std::fmt::Debug for GitCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Default => write!(formatter, "default"),
            Self::Token(_) => write!(formatter, "token"),
            Self::SshKey { .. } => write!(formatter, "SSH key"),
        }
    }
}

/// `SHA256:` plus the unpadded base64 of a host key's SHA-256, as OpenSSH
/// prints fingerprints.
pub fn ssh_fingerprint(sha256: &[u8]) -> String {
    format!(
        "SHA256:{}",
        base64::encode_config(sha256, base64::STANDARD_NO_PAD)
    )
}

/// Based roughly on Cargo's approach to handling authentication, but very pared
/// down.
///
/// https://github.com/rust-lang/cargo/blob/79b397d72c557eb6444a2ba0dc00a211a226a35a/src/cargo/sources/git/utils.rs#L588
fn make_credentials_callback<'a>(
    credentials: &'a GitCredentials,
    config: &'a git2::Config,
) -> impl (FnMut(&str, Option<&str>, CredentialType) -> Result<Cred, git2::Error>) + 'a {
    let mut cred_helper_tried = false;
    let mut token_tried = false;
    let mut key_tried = false;

    move |url, username, allowed_types| {
        if let GitCredentials::SshKey { private_key, .. } = credentials {
            if allowed_types.contains(CredentialType::USERNAME) {
                return Cred::username(username.unwrap_or("git"));
            }
            if allowed_types.contains(CredentialType::SSH_KEY) && !key_tried {
                key_tried = true;
                return Cred::ssh_key_from_memory(
                    username.unwrap_or("git"),
                    None,
                    private_key,
                    None,
                );
            }
            return Err(git2::Error::from_str(
                "the index's SSH key was not accepted",
            ));
        }

        if allowed_types.contains(CredentialType::USER_PASS_PLAINTEXT) {
            if let GitCredentials::Token(token) = credentials {
                if !token_tried {
                    token_tried = true;
                    // The token is the password. GitHub accepts a personal
                    // access token with any username, but an app installation
                    // token only with x-access-token, and neither as a username
                    // with an empty password.
                    return Cred::userpass_plaintext(username.unwrap_or("x-access-token"), token);
                }
            } else {
                if !cred_helper_tried {
                    cred_helper_tried = true;
                    return Cred::credential_helper(config, url, username);
                }
            }
        }

        if allowed_types.contains(CredentialType::DEFAULT) {
            return Cred::default();
        }

        Err(git2::Error::from_str("no authentication available"))
    }
}

/// Callbacks for every fetch and push: credentials, plus, when an SSH key is
/// configured, a check of the remote's host key against the pinned
/// fingerprints. Without pins, libgit2 decides as it always has.
fn remote_callbacks<'a>(
    credentials: &'a GitCredentials,
    config: &'a git2::Config,
) -> RemoteCallbacks<'a> {
    let mut callbacks = RemoteCallbacks::new();
    callbacks.credentials(make_credentials_callback(credentials, config));
    if let GitCredentials::SshKey {
        host_fingerprints, ..
    } = credentials
    {
        callbacks.certificate_check(move |certificate, host| {
            let Some(hostkey) = certificate.as_hostkey() else {
                return Ok(CertificateCheckStatus::CertificatePassthrough);
            };
            let Some(sha256) = hostkey.hash_sha256() else {
                return Err(git2::Error::from_str(&format!(
                    "{} offered no SHA-256 host key fingerprint",
                    host
                )));
            };
            let offered = ssh_fingerprint(sha256);
            if host_fingerprints
                .iter()
                .any(|pinned| pinned.trim_end_matches('=') == offered)
            {
                Ok(CertificateCheckStatus::CertificateOk)
            } else {
                // libgit2 replaces a refusal's message with its own generic
                // one, so say which key was refused here too.
                let message = format!(
                    "the SSH host key of {} ({}) is not one of the index's pinned keys",
                    host, offered
                );
                log::error!("{}", message);
                eprintln!("{}", message);
                Err(git2::Error::from_str(&message))
            }
        });
    }
    callbacks
}

/// We want to use a mock repo in tests but we don't want have to manually initialise it
/// or manage commiting new files. This method will ensure the test repo is a valid git repo
/// with all files commited to the main branch. Typically test-registries/primary-registry/index.
pub fn init_test_repo(path: &Path) -> anyhow::Result<()> {
    // If tests previous ran then this may already be a repo however we want to start fresh
    if path.join(".git").exists() {
        fs_err::remove_dir_all(path.join(".git"))?;
    }

    let repository = Repository::init_opts(
        path,
        RepositoryInitOptions::new().initial_head("refs/heads/main"),
    )?;
    let mut git_index = repository.index()?;

    for entry in WalkDir::new(path).min_depth(1) {
        let entry = entry?;
        let relative_path = entry.path().strip_prefix(path)?;

        if !relative_path.starts_with(".git") && entry.file_type().is_file() {
            // git add $file
            git_index.add_path(relative_path)?;
        }
    }

    // git commit -m "..."
    let sig = git2::Signature::now("PackageUser", "PackageUser@localhost")?;
    let tree = repository.find_tree(git_index.write_tree()?)?;

    repository.commit(
        Some("HEAD"),
        &sig,
        &sig,
        "Commit all files in test repo",
        &tree,
        &[],
    )?;

    Ok(())
}

pub fn open_or_clone(
    credentials: &GitCredentials,
    url: &Url,
    path: &Path,
) -> anyhow::Result<Repository> {
    let repo = match Repository::open(path) {
        Ok(repo) => repo,
        Err(_) => {
            if let Err(err) = fs_err::remove_dir_all(path) {
                // If we were unable to remove the directory because it
                // wasn't found, that's fine! We didn't want it here
                // anyways.
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err.into());
                }
            }

            fs_err::create_dir_all(path)?;
            clone(credentials, url, path)
                .with_context(|| format!("Error cloning Git repository {}", url))?
        }
    };

    Ok(repo)
}

pub fn clone(credentials: &GitCredentials, url: &Url, into: &Path) -> anyhow::Result<Repository> {
    let git_config = git2::Config::open_default()?;

    let mut fetch_options = FetchOptions::new();
    fetch_options.remote_callbacks(remote_callbacks(credentials, &git_config));

    let mut builder = RepoBuilder::new();
    builder.fetch_options(fetch_options);

    let repo = builder.clone(url.as_str(), into)?;
    Ok(repo)
}

pub fn commit_and_push(
    repository: &Repository,
    credentials: &GitCredentials,
    message: &str,
    index_path: &Path,
    modified_file: &Path,
) -> anyhow::Result<()> {
    let git_config = git2::Config::open_default()?;

    // libgit2 only accepts a relative path
    let relative_path = modified_file.strip_prefix(&index_path).with_context(|| {
        format!(
            "Path {} was not relative to package path {}",
            modified_file.display(),
            index_path.display()
        )
    })?;

    // git add $file
    let mut index = repository.index()?;
    index.add_path(relative_path)?;
    index.write()?;
    let tree_id = index.write_tree()?;
    let tree = repository.find_tree(tree_id)?;

    // git commit -m "..."
    let head = repository.head()?;
    let parent = repository.find_commit(head.target().unwrap())?;
    let sig = git2::Signature::now("PackageUser", "PackageUser@localhost")?;
    repository.commit(Some("HEAD"), &sig, &sig, &message, &tree, &[&parent])?;

    // git push
    let mut ref_status = Ok(());
    let mut callback_called = false;
    {
        let mut origin = repository.find_remote("origin")?;
        let mut callbacks = remote_callbacks(credentials, &git_config);
        callbacks.push_update_reference(|refname, status| {
            assert_eq!(refname, "refs/heads/main");
            if let Some(s) = status {
                ref_status = Err(format_err!("failed to push a ref: {}", s))
            }
            callback_called = true;
            Ok(())
        });
        let mut opts = git2::PushOptions::new();
        opts.remote_callbacks(callbacks);
        origin.push(&["refs/heads/main"], Some(&mut opts))?;
    }

    if !callback_called {
        bail!("update_reference callback was not called");
    }

    ref_status
}

pub fn update_index(credentials: &GitCredentials, repository: &Repository) -> anyhow::Result<()> {
    let git_config = git2::Config::open_default()?;

    let mut fetch_options = FetchOptions::new();
    fetch_options.remote_callbacks(remote_callbacks(credentials, &git_config));

    repository
        .find_remote("origin")?
        .fetch(&["main"], Some(&mut fetch_options), None)
        .with_context(|| format!("could not fetch Git repository"))?;

    let mut options = git2::build::CheckoutBuilder::new();
    options.force();

    // "git reset --hard" to the latest commit in the remote repo
    let commit = repository.find_reference("FETCH_HEAD")?.peel_to_commit()?;
    repository
        .reset(
            &commit.into_object(),
            git2::ResetType::Hard,
            Some(&mut options),
        )
        .with_context(|| format!("could not reset git repo to fetch_head"))?;

    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    /// Clones from the real github.com over SSH with a key GitHub has never
    /// seen. The host key is checked before authentication, so a pinned
    /// GitHub key must get as far as being refused for authentication.
    #[test]
    #[ignore = "needs network access to github.com"]
    fn github_host_keys_pass_and_an_unknown_key_is_refused_for_auth() {
        let key = std::env::var("WALLY_TEST_SSH_KEY_FILE").expect("set WALLY_TEST_SSH_KEY_FILE");
        let private_key = fs_err::read_to_string(key).unwrap();
        let url = Url::parse("ssh://git@github.com/UpliftGames/wally-index.git").unwrap();
        let into = tempfile::tempdir().unwrap();
        let error = clone(
            &GitCredentials::github_ssh_key(private_key),
            &url,
            into.path(),
        )
        .err()
        .expect("an unregistered key cloned from GitHub");
        let message = format!("{:#}", error);
        assert!(
            message.contains("the index's SSH key was not accepted"),
            "{}",
            message
        );

        // Pins that GitHub's keys do not match are refused before any
        // authentication; nothing falls back to accepting the key.
        let wrong = GitCredentials::SshKey {
            private_key: fs_err::read_to_string(std::env::var("WALLY_TEST_SSH_KEY_FILE").unwrap())
                .unwrap(),
            host_fingerprints: vec![ssh_fingerprint(&[0; 32])],
        };
        let into = tempfile::tempdir().unwrap();
        let message = format!(
            "{:#}",
            clone(&wrong, &url, into.path())
                .err()
                .expect("an unpinned host key was accepted")
        );
        assert!(message.contains("hostkey"), "{}", message);
    }

    /// GitHub's SSH host keys, as https://api.github.com/meta publishes them
    /// in `ssh_keys`.
    const GITHUB_HOST_KEYS: &[&str] = &[
        "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
        "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
        "AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
    ];

    /// Each pinned fingerprint is worked out from GitHub's published public
    /// keys, so a mistyped pin fails here rather than at clone time.
    #[test]
    fn github_pins_match_githubs_published_host_keys() {
        use sha2::{Digest, Sha256};
        let derived: Vec<String> = GITHUB_HOST_KEYS
            .iter()
            .map(|key| ssh_fingerprint(&Sha256::digest(&base64::decode(key).unwrap())))
            .collect();
        let mut pinned: Vec<String> = GITHUB_SSH_FINGERPRINTS
            .iter()
            .map(|pin| pin.to_string())
            .collect();
        let mut derived_sorted = derived.clone();
        pinned.sort();
        derived_sorted.sort();
        assert_eq!(pinned, derived_sorted);
    }

    #[test]
    fn fingerprints_print_like_ssh_keygen() {
        // ssh-keygen -lf prints SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU
        // for the SHA-256 of nothing.
        let empty = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(
            ssh_fingerprint(&empty),
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        );
    }

    #[test]
    fn github_keys_are_pinned_for_github_indexes() {
        match GitCredentials::github_ssh_key("key".to_owned()) {
            GitCredentials::SshKey {
                host_fingerprints, ..
            } => assert_eq!(host_fingerprints.len(), GITHUB_SSH_FINGERPRINTS.len()),
            _ => panic!("expected an SSH key"),
        }
    }

    #[test]
    fn credentials_never_print_their_secret() {
        let token = GitCredentials::Token("ghs_secret".to_owned());
        let key = GitCredentials::github_ssh_key("PRIVATE KEY".to_owned());
        assert_eq!(format!("{:?}", token), "token");
        assert_eq!(format!("{:?}", key), "SSH key");
    }
}
