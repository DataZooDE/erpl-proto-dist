# Versioning and upgrades

## Tags

Every release is a git tag named after its release date:

```
vYYYY.M.D        e.g. v2026.12.6
vYYYY.M.D.N      a second release on the same day, e.g. v2026.12.6.1
```

Month and day have no leading zero. Tags are never moved or deleted: a tag
always means the same source.

The crates' own `version` in `Cargo.toml` (currently `0.0.1`) does **not**
change with each release. Identify a release by its tag, not by the crate
version.

## The API is pre-1.0

erpl-proto has no stability guarantee yet. Public types and functions can
change between any two releases. Breaking changes are listed in the
[changelog](../CHANGELOG.md).

## Always pin a tag

```toml
erpl-proto = { git = "https://github.com/DataZooDE/erpl-proto-dist", tag = "v2026.12.6" }
```

Do not use `branch = "main"` or no `tag`/`rev` at all: your build would then
change whenever we release, and `cargo update` would pull a release you have
not tested. Commit your `Cargo.lock` for applications, so that the exact
revision is recorded.

## Upgrading

1. Read the [changelog](../CHANGELOG.md) entries between your tag and the new
   one.
2. Change the `tag` in `Cargo.toml` (in every crate of yours that names
   erpl-proto or erpl-proto-arrow: they must use the same tag).
3. `cargo update -p erpl-proto` (and `-p erpl-proto-arrow` if you use it).
4. Build, and run your tests against a test or quality system before you
   roll out.

## Where to find releases

- [Releases](https://github.com/DataZooDE/erpl-proto-dist/releases), with notes
- [CHANGELOG.md](../CHANGELOG.md), newest first
- [Tags](https://github.com/DataZooDE/erpl-proto-dist/tags)
