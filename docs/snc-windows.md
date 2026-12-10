# SNC and single sign-on on Windows (SAP Secure Login Client)

With SNC, the RFC connection is authenticated, integrity-protected and
encrypted by SAP's own crypto library. With SAP Secure Login Client (SLC) on
the workstation, the logon also needs **no password**: SAP maps the Windows
user's SLC credential to an SAP user.

## Prerequisites

- **SAP Secure Login Client** installed and showing an active credential for
  the Windows user that runs your program (the SLC tray icon lists it).
- **The SAP user is mapped** to that identity: transaction SU01, tab *SNC*,
  holds the user's SNC name. SAP GUI single sign-on working for the same
  Windows user on the same system is a good sign that this is in place.
- **The server's SNC name**, for example `p:CN=ABC, OU=SAP, O=Example, C=DE`
  or, for Kerberos, `p:CN=SAPServiceABC@EXAMPLE.COM`. Copy it from the SAP
  Logon entry of that system (*Properties → Network → SNC name*) or ask your
  SAP Basis team. It is the profile parameter `snc/identity/as` on the server.

## 1. Enable the feature

```toml
erpl-proto = { git = "https://github.com/DataZooDE/erpl-proto-dist", tag = "vYYYY.M.D", features = ["snc"] }
```

Nothing is linked at build time. erpl-proto loads the SNC library when a
connection is opened, so the build needs no SAP files.

## 2. Find the SNC library

Use the **64-bit** `sapcrypto.dll` that Secure Login Client installs. The
SAP GUI/SLC installation usually sets the environment variable `SNC_LIB_64`
to it:

```powershell
$env:SNC_LIB_64
# typically: C:\Program Files\SAP\FrontEnd\SecureLogin\lib\sapcrypto.dll
```

Pass the **full path**. A 32-bit library (from `Program Files (x86)`) cannot be
loaded into a 64-bit program.

`sapcrypto.dll` is SAP software installed with SLC. Do not ship it with your
application; it is already on every workstation that runs SLC.

## 3. Configure the connection

| SAP parameter | erpl-proto | Value |
|---|---|---|
| `snc_mode=1` | `snc: Some(SncConfig { .. })` | SNC on |
| `snc_lib` | `SncConfig::library` | full path of `sapcrypto.dll` |
| `snc_partnername` | `SncConfig::partner_name` | the server's SNC name, **exactly**, including the `p:` prefix |
| `snc_myname` | `SncConfig::my_name` | leave empty: use the current Windows user's SLC credential |
| `snc_qop=9` (or `3`) | `SncConfig::qop = Qop::Privacy` | authentication, integrity and encryption; `Qop::Integrity` and `Qop::Authentication` correspond to `2` and `1` |
| `snc_sso=1` | `snc_sso: true` | log on with the SNC identity; no user, no password |

This is also in the repository as `crates/erpl-proto/examples/snc_sso.rs`:

```rust
use erpl_proto::{Connection, ConnectionParams, Qop, SncConfig};

let params = ConnectionParams {
    host: "sap.example.com".into(),
    sysnr: "00".into(),
    client: "100".into(),
    lang: "EN".into(),
    // No user and no password: SAP maps the SNC identity to a user.
    snc_sso: true,
    snc: Some(SncConfig {
        library: std::env::var("SNC_LIB_64").expect("SNC_LIB_64"),
        // Empty: use the default credential of the current Windows user.
        my_name: String::new(),
        // The server's SNC name, exactly as configured, including "p:".
        partner_name: "p:CN=ABC, OU=SAP, O=Example, C=DE".into(),
        qop: Qop::Privacy,
    }),
    ..Default::default()
};

let mut conn = Connection::open(&params)?;
println!("logged on via SNC as {}", conn.system.user);
```

Run the example:

```powershell
$env:SAP_ASHOST = "sap.example.com"; $env:SAP_SYSNR = "00"; $env:SAP_CLIENT = "100"
$env:SNC_PARTNERNAME = "p:CN=ABC, OU=SAP, O=Example, C=DE"
cargo run -p erpl-proto --features snc --example snc_sso
```

## 4. Port

With SNC, erpl-proto connects to port **`48NN`**, the gateway's secure service
(`sapgwNNs`), instead of `33NN`. If your landscape accepts SNC on another port,
set `port: Some(..)` in `ConnectionParams`. A connection that is refused or
times out before any SNC error usually means that port is not open between the
workstation and the server.

## 5. Run as the right Windows user

The SLC credential belongs to the logged-on Windows user. Run the program in
that user's session:

- A Windows service running as `LocalSystem` or a service account has no SLC
  credential and cannot log on this way.
- A scheduled task must run as that user, with *Run only when user is logged
  on*.
- *Run as administrator* with a different admin account uses that account's
  credential, not yours.

## 6. Password logon over SNC

To encrypt the connection but still log on with user and password, set
`snc: Some(..)`, keep `snc_sso: false`, and fill in `user` and `password`.

## SECUDIR

Secure Login Client needs no `SECUDIR`. It matters only for setups that
authenticate with a PSE file instead of SLC: `SECUDIR` must then point to the
directory that contains the PSE and its credentials (`cred_v2`), and must be
set for the user that runs the program.

## When it fails

See [troubleshooting.md](troubleshooting.md#snc). SNC errors carry the SNC
library's own explanation of the status code, e.g.
`Server does not trust my certificate path`. Include that text when
asking for help.
