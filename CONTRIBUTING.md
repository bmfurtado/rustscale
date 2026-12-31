# Contributing

## Workflow

- Every change goes through a pull request; `main` is never pushed to
  directly. PRs are squash-merged, so each lands as one commit.
- CI must be green: fmt, clippy, unit tests, the conformance manifest,
  `cargo-deny`, and the Docker integration tests. The check `CI passed`
  sums them up and is required to merge; the jobs with Tailscale's
  unstable client may fail without failing it.
- See [AGENTS.md](AGENTS.md) for the rules that keep AI-assisted changes
  honest; they apply to human contributors too.

## Signed commits

Commits on `main` must be signed. GitHub signs squash-merge commits with
its own key, so merged PRs are verified even if a branch has unsigned
commits, but please sign your own commits anyway.

With an SSH key (simplest):

```sh
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
```

Then add the same public key on GitHub under Settings → SSH and GPG keys
as a **Signing key**.

## Repository settings

Branch protection for `main` is kept as code in
[.github/ruleset-main.json](.github/ruleset-main.json) and is active:
signed commits, PRs only, the check `CI passed`, squash merges only, no
force pushes or deletion.
GitHub does not sync this file: after changing it, re-import it under
Settings → Rules → Rulesets (or edit the ruleset there and update the
file to match).

## Releasing

A release is a tag. Set `version` under `[workspace.package]` in
`Cargo.toml` (and the same number on the crates under
`[workspace.dependencies]`) in a pull request, merge it, then tag that
commit `v<version>` and push the tag. The
[Package workflow](.github/workflows/package.yml) refuses a tag that does
not match the version, runs CI on the tagged commit, builds and checks
the image, the archives and the Debian packages for both architectures,
and only if all of that passes pushes the image to the repository's
container registry and creates the GitHub release with the archives, the
packages, their checksums and generated notes. A version with a suffix, such as
`v0.2.0-rc.1`, is published as a pre-release and leaves the `latest`
image tag alone, as does a release older than the newest one.

The first image pushed to the registry is private until its visibility
is changed under the package's settings on GitHub.
