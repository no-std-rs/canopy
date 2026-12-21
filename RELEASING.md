# Native Cargo releases

The trusted `.runnerless-ci.ts` program calls `release.please()` and stages
`packages.crates` publication operations. `.ci-toolkit.yml` declares
`strategy: cargo` for all six public workspace crates, each with its own version
file, changelog, and `<crate>-vX.Y.Z` tag namespace.

| Crate | Manifest | Version file | Tag |
|---|---|---|---|
| `canopy-proto` | `crates/canopy-proto/Cargo.toml` | `crates/canopy-proto/version.txt` | `canopy-proto-vX.Y.Z` |
| `canopy-db` | `crates/canopy-db/Cargo.toml` | `crates/canopy-db/version.txt` | `canopy-db-vX.Y.Z` |
| `canopy-emu` | `crates/canopy-emu/Cargo.toml` | `crates/canopy-emu/version.txt` | `canopy-emu-vX.Y.Z` |
| `canopy-capture` | `crates/canopy-capture/Cargo.toml` | `crates/canopy-capture/version.txt` | `canopy-capture-vX.Y.Z` |
| `canopy-adapters` | `crates/canopy-adapters/Cargo.toml` | `crates/canopy-adapters/version.txt` | `canopy-adapters-vX.Y.Z` |
| `canopy-cli` | `crates/canopy-cli/Cargo.toml` | `crates/canopy-cli/version.txt` | `canopy-cli-vX.Y.Z` |

## Release lifecycle

Initial baseline tags (`<crate>-v0.0.0`) anchor each track's first Release Please range so the first release proposes `0.1.0` for all six crates.

1. **Proposal**: On conventional commits (`feat`, `fix`, `perf`) merged to `main`,
   Runnerless opens one atomic release PR on
   `release-please--branches--main--tracks--cargo-workspace`, updating crate
   versions, workspace dependency constraints, `Cargo.lock`, per-crate
   `version.txt`, and per-crate `CHANGELOG.md`.
2. **Tagging**: Merging the release PR causes Runnerless to create `<crate>-vX.Y.Z`
   tags and GitHub Releases for changed crates in dependency order:
   `canopy-proto` -> `canopy-db` -> `canopy-emu` & `canopy-capture` -> `canopy-adapters` -> `canopy-cli`.
3. **Asset preparation**: `.github/workflows/publish-release.yml` checks out the
   immutable tag, waits for any local dependencies to become visible on crates.io,
   packages with pinned Cargo `1.95.0` (`--locked --registry crates-io`), captures
   the upload body against a loopback registry, and attaches
   `<crate>-<version>.cargo-upload` + `SHA256SUMS` to the GitHub Release. GitHub
   Actions never holds a crates.io credential.
4. **Publication**: **Runnerless alone publishes to crates.io** using the vaulted
   token configured for `no-std-rs/canopy`, honoring dependency ordering and
   reporting `crates.io / <crate>` commit checks.

## Configure the Runnerless destination

Keep `no-std-rs/canopy` adopted in Runnerless, configure its **crates.io**
publishing destination with all six packages and exact per-package tag prefixes
(`<crate>-v`), bind the organization or repository crates.io token (with
`publish-new` for the initial release and `publish-update` thereafter), and
enable the **Production** environment.

## Retry an interrupted crate release

Dispatch **Prepare Cargo release for Runnerless** against the existing release tag:

```sh
gh workflow run publish-release.yml --repo no-std-rs/canopy -f tag=canopy-proto-v0.1.0
```
