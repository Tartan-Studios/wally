# Tartan Studios' wally releases

This fork publishes two kinds of release, both for every platform Tartan's
machines and Rokit install on: Linux arm64 and x86_64, macOS arm64 and x86_64,
and Windows x86_64. Upstream publishes no Linux arm64 build, which Tartan's
Graviton CI machines need (TAR-2656).

- **Upstream tags**, `X.Y.Z` or `vX.Y.Z`, unchanged. Never change the code an
  upstream tag holds: a release under upstream's tag must be upstream's.
- **Tartan builds**, `vX.Y.Z-tartan.N`, of a commit on this fork's `main`.
  `main` is upstream's plus the changes listed in `CHANGELOG.md`'s unreleased
  section: `WALLY_AUTH_CONFIG`, index tokens, and the backend's `jwt` auth
  mode and SSH deploy keys. Both crates' versions in `Cargo.toml` are the
  build's version, so `wally --version` names it.

Upstream's tag-triggered release workflow is disabled here, so pushing a tag
releases nothing by itself. `.github/workflows/tartan-release.yml` checks out
the tag, builds wally with the tag's own `Cargo.lock` (Rust 1.70.0 for an
upstream tag, the backend Dockerfile's Rust for a Tartan build), linking
OpenSSL statically on macOS as upstream's release does, and releases it under
that same tag as `wally-<version>-<os>-<arch>.zip` zips, each holding the
executable and upstream's licence, with a `.sha256` beside each. Rokit picks a
zip by the OS and architecture words in its name.

A Tartan build also carries
`wally-registry-backend-<version>-lambda-al2023-x86_64.zip`: the registry
backend, with the `s3-storage` and `aws-secrets` features, as the `bootstrap`
of an AWS Lambda function on the `provided.al2023` runtime with AWS Lambda Web
Adapter. OpenSSL and libgit2 are linked statically. Its name has no OS word,
so Rokit never picks it. This repository deploys nothing: whoever runs the
registry downloads that zip, checks its `.sha256` and deploys it themselves.

## Releasing

1. For an upstream tag, fetch upstream's tags and push the one you want,
   `git push origin refs/tags/<tag>`. For a Tartan build, set both crates'
   versions to `X.Y.Z-tartan.N` in a pull request, merge it, then tag the
   merge commit on `main` and push the tag. The workflow refuses a Tartan tag
   that is not on `main`.
2. Run the workflow from `main`:
   `gh workflow run tartan-release.yml -R Tartan-Studios/wally --ref main -f tag=<tag>`.
   Pass `-f dry-run=true` to build every zip and publish nothing.
3. Pin it, as `wally = "Tartan-Studios/wally@<version>"` in a `rokit.toml`
   or by the release's zip and its `.sha256`.

A pull request into `main` dry-runs the workflow on its own head as a Tartan
build, the backend zip included, so its crates must carry a Tartan version.
Pull requests build and check the packages locally on each runner. Only manual
runs upload the zips as workflow artifacts, including manual dry runs.

Blacksmith runs Windows jobs on x64 and macOS jobs on Apple Silicon. The
Windows ARM64 CI job cross-compiles the CLI and its tests without executing
ARM64 binaries. Windows x64 still runs the tests. The Intel macOS release
cross-compiles OpenSSL from Homebrew's verified source and checks the binary
architecture and linked libraries before packaging.
