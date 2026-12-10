# Getting started

## 1. Add the dependency

erpl-proto is used as a Cargo git dependency, always pinned to a release tag:

```toml
[dependencies]
erpl-proto = { git = "https://github.com/DataZooDE/erpl-proto-dist", tag = "vYYYY.M.D" }
```

With SNC (encryption and single sign-on):

```toml
erpl-proto = { git = "https://github.com/DataZooDE/erpl-proto-dist", tag = "vYYYY.M.D", features = ["snc"] }
```

Pick the tag from the [releases page](https://github.com/DataZooDE/erpl-proto-dist/releases).
Never depend on a branch: see [versioning.md](versioning.md).

| Feature | Adds |
|---|---|
| `snc` | SNC via SAP's CommonCryptoLib, loaded at runtime ([snc-windows.md](snc-windows.md)) |
| `async` | `AsyncConnection`, a tokio-based client |
| `wsrfc` | RFC over WebSocket (TLS, client-certificate or ticket logon) |

For Arrow output, add `erpl-proto-arrow` from the same repository and tag.

The repository is public, so no credentials are needed to fetch it, neither on
a workstation nor in CI. **Behind a corporate proxy** or a TLS-inspecting
firewall, let Cargo use the system's `git`, which already knows the proxy and
the company's root certificates. Add this to `.cargo/config.toml` in your
project:

```toml
[net]
git-fetch-with-cli = true
```

## 2. A complete example

This program logs on with user and password, calls `STFC_CONNECTION` and reads
five rows of table `T000`. It is also in this repository as
`crates/erpl-proto/examples/getting_started.rs`.

```rust
use erpl_proto::{Connection, ConnectionParams, ReadTableOptions};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn main() -> Result<(), erpl_proto::Error> {
    let params = ConnectionParams {
        host: env("SAP_ASHOST"),
        // Exactly two digits. The client dials the gateway on 33<sysnr>.
        sysnr: env_or("SAP_SYSNR", "00"),
        client: env_or("SAP_CLIENT", "100"),
        user: env("SAP_USER"),
        password: env("SAP_PASSWD"),
        lang: env_or("SAP_LANG", "EN"),
        ..Default::default()
    };

    let mut conn = Connection::open(&params)?;
    println!(
        "logged on to {} as {} (kernel {})",
        conn.system.system_id, conn.system.user, conn.system.kernel_release
    );

    // `invoke` looks the function's interface up once per connection, pads the
    // inputs to their declared widths and returns every export.
    let result = conn.invoke("STFC_CONNECTION", &[("REQUTEXT", "Hello from erpl-proto")])?;
    println!("ECHOTEXT: {}", result.get("ECHOTEXT").unwrap_or_default());
    println!("RESPTEXT: {}", result.get("RESPTEXT").unwrap_or_default());

    // RFC_READ_TABLE under the hood, paged so no single reply gets too large.
    let rows = conn.read_table(
        "T000",
        &ReadTableOptions {
            fields: vec!["MANDT".into(), "MTEXT".into()],
            max_rows: Some(5),
            ..Default::default()
        },
    )?;
    for row in &rows {
        let fields: Vec<&str> = row.fields().map(str::trim).collect();
        println!("T000: {}", fields.join(" | "));
    }

    conn.close()
}
```

Run it from a checkout of this repository:

```sh
SAP_ASHOST=sap.example.com SAP_SYSNR=00 SAP_CLIENT=100 \
SAP_USER=RFC_USER SAP_PASSWD='...' \
    cargo run -p erpl-proto --example getting_started
```

On Windows (PowerShell):

```powershell
$env:SAP_ASHOST = "sap.example.com"; $env:SAP_SYSNR = "00"; $env:SAP_CLIENT = "100"
$env:SAP_USER = "RFC_USER"; $env:SAP_PASSWD = "..."
cargo run -p erpl-proto --example getting_started
```

### Calling other function modules

- `invoke(function, &[(name, value)])` is the everyday call. It fetches the
  function's interface (cached per connection), converts each input to the
  declared type and returns every export. Values can be `&str` or an
  `RfcValue` (`RfcValue::Int(7)`, `RfcValue::Text(..)`, ...).
- `CallResult::get(name)` returns a scalar export as text, trimmed;
  `value(name)` returns it typed; `table(name)` returns a table parameter.
- `call_typed::<I, O>(function, &input)` maps inputs and outputs to your own
  `serde` structs.
- `invoke_with_tables(..)` sends table parameters.

An ABAP exception comes back as `Error::AbapException { key, message, dump, .. }`.
`key` is the exception name the function module declares. If `dump` is true,
the failure was a `MESSAGE` or a runtime error and not a declared exception:
the server has then ended the session, so open a new connection before calling
again.

`cargo doc -p erpl-proto --open` renders the full API reference.

## 3. Connection parameters

`ConnectionParams` has a `Default`. Set what differs from it:

| Field | Default | Meaning |
|---|---|---|
| `host` | `"localhost"` | Application server host name or IP (SAP's `ashost`). |
| `sysnr` | `"00"` | System number (instance number), **exactly two digits**. |
| `client` | `"001"` | SAP client (`MANDT`), three digits. |
| `user` | empty | SAP user name. |
| `password` | empty | Password. Not used when `snc_sso` is set. |
| `lang` | `"EN"` | Two-letter logon language (`DE`, `EN`, ...). |
| `port` | `None` | Overrides the gateway port derived from `sysnr`. |
| `connect_timeout` | 30 s | Time allowed for the TCP connect. |
| `io_timeout` | 60 s | Applied to every socket read and write; raise it for long-running function modules. |
| `program` | `"erpl_proto"` | Program name the gateway records for this client. |
| `snc`, `snc_sso` | off | SNC settings, with the `snc` feature: see [snc-windows.md](snc-windows.md). |

### Gateway, not dispatcher

An RFC client connects to the SAP **gateway**, port `33NN`, where `NN` is the
system number. It does not use the dispatcher port `32NN` that SAP GUI uses.
With SNC the port is `48NN` (the gateway's secure service `sapgwNNs`).
If your landscape uses a different port, set `port` explicitly.

`sysnr` must be exactly two digits (`"00"`, `"01"`, `"42"`). A value that does
not parse as a number is treated as `00`, so the client then dials port 3300
on that host. A wrong system number either fails to connect (nothing listens
on that port), or reaches some other gateway, which then answers
`partner ... not reached` because the client announced an instance it does not
know (see [troubleshooting.md](troubleshooting.md)).

### Message server (load balancing)

To let the message server pick an application server from a logon group:

```rust
let conn = Connection::open_load_balanced(
    &params,          // host and port are ignored; sysnr comes from the message server
    "sapms.example.com",
    "3600",           // message server port (36NN) as a number; service names are not resolved
    "PUBLIC",         // logon group
    None,             // or Some("reachable-host") if the server's own name does not resolve from here
)?;
```

### SAProuter

```rust
let conn = Connection::open_via_router(&params, "/H/saprouter.example.com/S/3299")?;
```

The route lists only the router hops; the final destination comes from
`params`.

## 4. Building and testing this repository

```sh
cargo build --release
cargo build --release --features erpl-proto/snc
cargo test
cargo build --examples
```

None of the tests needs an SAP system.
