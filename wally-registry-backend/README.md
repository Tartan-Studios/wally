# Wally Registry Backend
This directory contains the backend to the Wally registry. It's the interface that clients use for downloading, publishing, and yanking packages.

## Requirements
- Rust 1.80.0+
- C toolchain for OpenSSL

## Running
A Dockerfile that builds and runs the backend in located in [backend.Dockerfile][Dockerfile] in the root of this repository.

For development, running this project is easy:

``` bash
cargo run
```

## Configuration
The backend reads [`Rocket.toml`](Rocket.toml), then environment variables prefixed with `WALLY_`, such as `WALLY_INDEX_URL` for `index_url`. The main settings are:

- `index_url`: the Git repository holding the package index.
- `storage`: where package archives live, `{ type = "local" }`, `{ type = "gcs", bucket = "..." }` or, with the `s3-storage` feature, `{ type = "s3", bucket = "..." }`.
- `auth`: what reading and publishing require, below.
- `minimum_wally_version`: the oldest client that may download or publish.

### Authentication
- `{ type = "unauthenticated" }`: anyone reads, nobody publishes.
- `{ type = "api-key", value = "..." }`: one key reads and publishes.
- `{ type = "double-api-key", value = { read = "...", write = "..." } }`: separate keys; without `read`, reads are public.
- `{ type = "github-o-auth", value = { client-id = "...", client-secret = "..." } }`: publishers sign in with GitHub; reads are public.
- `{ type = "jwt", value = { issuer = "...", audience = "...", keys = ["..."] } }`: short-lived tokens from a token service you trust. Every read route (package contents, metadata and search) needs a token with the `wally:read` scope, and publishing needs `wally:publish`. Only `/` stays open.

A `jwt` token is a compact JWS signed with ES256 by one of `keys`, each a P-256 public key as base64 DER (SubjectPublicKeyInfo) or PEM. It must carry `iss` equal to `issuer`, `aud` equal to or listing `audience`, `sub`, `iat` and `exp`, with at most `max-lifetime` seconds (default 3600) between them, and a space-separated `scope`. `nbf` is honoured when present, and clocks may differ by 30 seconds. The backend holds no secret for this mode and makes no network calls to verify a token; to rotate, list the new key beside the old one, then remove the old one. Clients send the token as `Authorization: Bearer <token>`, from `auth.toml` or `WALLY_AUTH_CONFIG`.

### Index credentials
The backend clones the index at startup and pushes to it when a package is published.

- `github_token`: a token offered over HTTPS.
- `index_ssh_key`: a private key, in OpenSSH or PEM form, offered over SSH, such as a deploy key with write access to the index alone. `index_url` must be an `ssh://` URL.
- `index_ssh_key_secret`: with the `aws-secrets` feature, the ARN of an AWS Secrets Manager secret holding that key, read once at startup.
- `index_ssh_fingerprints`: the `SHA256:...` fingerprints the index's SSH host key must match. They default to GitHub's published keys, and any other host key is refused.

Without any of these, the machine's own Git configuration is used.

[Dockerfile]: ../backend.Dockerfile
