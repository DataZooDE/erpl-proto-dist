//! Single sign-on over SNC, with no password: the identity is whatever the
//! SNC library holds for the current OS user -- on Windows, the SAP Secure
//! Login Client credential of the logged-on user.
//!
//! This is the example from the customer documentation
//! (`dist/docs/snc-windows.md`); change both together. Build it with the `snc`
//! feature:
//!
//! ```text
//! $env:SAP_ASHOST = "sap.example.com"; $env:SAP_SYSNR = "00"; $env:SAP_CLIENT = "100"
//! $env:SNC_PARTNERNAME = "p:CN=ABC, OU=SAP, O=Example, C=DE"
//! cargo run -p erpl-proto --features snc --example snc_sso
//! ```

#[cfg(feature = "snc")]
fn main() -> Result<(), erpl_proto::Error> {
    use erpl_proto::{Connection, ConnectionParams, Qop, SncConfig};

    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
    let env_or = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.into());

    // SAP's convention: SNC_LIB_64 names the 64-bit library. Secure Login
    // Client installs it as ...\SecureLogin\lib\sapcrypto.dll.
    let library = std::env::var("SNC_LIB")
        .or_else(|_| std::env::var("SNC_LIB_64"))
        .expect("set SNC_LIB or SNC_LIB_64 to the full path of sapcrypto.dll");

    let params = ConnectionParams {
        host: env("SAP_ASHOST"),
        sysnr: env_or("SAP_SYSNR", "00"),
        client: env_or("SAP_CLIENT", "100"),
        lang: env_or("SAP_LANG", "EN"),
        // No user and no password: SAP maps the SNC identity to a user.
        snc_sso: true,
        snc: Some(SncConfig {
            library,
            // Empty: use the default credential of the current OS user.
            my_name: env_or("SNC_MYNAME", ""),
            // The server's SNC name, exactly as configured, including "p:".
            partner_name: env("SNC_PARTNERNAME"),
            qop: Qop::Privacy,
        }),
        ..Default::default()
    };

    let mut conn = Connection::open(&params)?;
    println!("logged on via SNC as {}", conn.system.user);
    let result = conn.invoke("STFC_CONNECTION", &[("REQUTEXT", "SNC single sign-on")])?;
    println!("ECHOTEXT: {}", result.get("ECHOTEXT").unwrap_or_default());
    conn.close()
}

#[cfg(not(feature = "snc"))]
fn main() {
    eprintln!("build this example with --features snc");
    std::process::exit(2);
}
