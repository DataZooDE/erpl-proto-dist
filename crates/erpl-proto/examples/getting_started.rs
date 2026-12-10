//! Log on with user and password, call `STFC_CONNECTION`, read a few rows of
//! `T000`.
//!
//! This is the example from the customer documentation
//! (`dist/docs/getting-started.md`); change both together.
//!
//! ```text
//! SAP_ASHOST=sap.example.com SAP_SYSNR=00 SAP_CLIENT=100 \
//! SAP_USER=RFC_USER SAP_PASSWD=... \
//!     cargo run -p erpl-proto --example getting_started
//! ```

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
