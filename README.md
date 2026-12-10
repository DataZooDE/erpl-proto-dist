# erpl-proto

*Deutsche Fassung: [README.de.md](README.de.md)*

A pure-Rust implementation of SAP's RFC protocol, for calling ABAP function
modules and reading tables from Rust.

- **No SAP NW RFC SDK.** erpl-proto talks to the SAP gateway directly. There is
  no `sapnwrfc.dll` / `libsapnwrfc.so` to download, license or ship.
- **No ICU.** The SDK's ICU libraries are not needed either.
- **One binary.** Your application builds to a single executable; the only
  optional runtime component is SAP's own CommonCryptoLib (`sapcrypto`), and
  only when you use SNC.

This repository is the customer distribution of erpl-proto by
[DataZoo GmbH](https://data-zoo.de). It contains the released source of the
library crates, one tag per release.

## What is in it

| Crate | What it does |
|---|---|
| `erpl-proto` | The client (and an RFC server). Connect, log on, call function modules, read tables. Features: `snc`, `async`, `wsrfc`. |
| `erpl-proto-wire` | The protocol core with no I/O. Pulled in by `erpl-proto`; you rarely use it directly. |
| `erpl-proto-snc` | SNC (Secure Network Communications) over SAP's CommonCryptoLib, loaded at runtime. Pulled in by the `snc` feature. |
| `erpl-proto-arrow` | Decodes table reads into Apache Arrow record batches. Optional. |

Capabilities: password and SNC logon (including single sign-on), function calls
with ABAP exceptions, structures and tables, `RFC_READ_TABLE` reads with
paging, a connection pool, transactional and queued RFC (tRFC/qRFC), message
server load balancing, SAProuter, RFC over WebSocket (`wsrfc` feature), and
serving inbound calls as a registered RFC server.

## Supported platforms

| Platform | Verified by |
|---|---|
| Linux x86_64 | built and tested for every release |
| Windows x64, MSVC toolchain (`x86_64-pc-windows-msvc`) | built (including SNC) and tested for every release |
| macOS (Apple silicon and Intel) | built and tested in DataZoo's development CI |
| Linux arm64 | compile-checked in DataZoo's development CI |

Minimum Rust version: **1.85**.

## Quick start

In `Cargo.toml`:

```toml
[dependencies]
erpl-proto = { git = "https://github.com/DataZooDE/erpl-proto-dist", tag = "vYYYY.M.D" }
```

Replace `vYYYY.M.D` with a tag from the
[releases page](https://github.com/DataZooDE/erpl-proto-dist/releases).
Then:

```rust
use erpl_proto::{Connection, ConnectionParams};

let mut conn = Connection::open(&ConnectionParams {
    host: "sap.example.com".into(),
    sysnr: "00".into(),
    client: "100".into(),
    user: "RFC_USER".into(),
    password: std::env::var("SAP_PASSWD").unwrap(),
    ..Default::default()
})?;
let result = conn.invoke("STFC_CONNECTION", &[("REQUTEXT", "Hello")])?;
println!("{}", result.get("ECHOTEXT").unwrap_or_default());
```

## Documentation

- [Getting started](docs/getting-started.md): dependency, connection parameters, a complete example
- [SNC and single sign-on on Windows](docs/snc-windows.md): SAP Secure Login Client
- [Troubleshooting](docs/troubleshooting.md): the errors you are likely to see, and wire tracing
- [Versioning and upgrades](docs/versioning.md)
- [Licence in plain language](docs/licence.md)
- [Changelog](CHANGELOG.md)

The API reference is generated from the source:
`cargo doc -p erpl-proto --features snc --open`.

Source comments sometimes refer to `docs/spec/` and `captures/`. Those are
part of DataZoo's development repository (the protocol specification and its
evidence) and are not included in this distribution.

## Licence

erpl-proto is licensed under the **Business Source License 1.1** (see
[LICENSE](LICENSE)). In short: you may use it in production for your own
organisation, including inside applications you build and run internally.
Offering it to third parties as part of a hosted or embedded product requires
a commercial licence from DataZoo. Each version converts to MPL 2.0 on its
Change Date. Read [docs/licence.md](docs/licence.md) for the details;
`LICENSE` is authoritative.

erpl-proto is not affiliated with, sponsored by, or endorsed by SAP SE. "SAP",
"ABAP" and "NetWeaver" are trademarks of SAP SE.

## Support

- Questions and bug reports: [GitHub issues](https://github.com/DataZooDE/erpl-proto-dist/issues)
- Anything you do not want to post publicly (system details, traces, licensing): contact@data-zoo.de
- Security issues: see [SECURITY.md](SECURITY.md)
