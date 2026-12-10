# erpl-proto

*English version: [README.md](README.md)*

Eine Implementierung des SAP-RFC-Protokolls in reinem Rust: ABAP-Funktionsbausteine
aufrufen und Tabellen lesen, direkt aus Rust.

- **Kein SAP NW RFC SDK.** erpl-proto spricht direkt mit dem SAP-Gateway. Es gibt
  keine `sapnwrfc.dll` / `libsapnwrfc.so`, die heruntergeladen, lizenziert oder
  mitgeliefert werden muss.
- **Kein ICU.** Auch die ICU-Bibliotheken des SDK entfallen.
- **Eine einzige Binärdatei.** Die Anwendung wird zu einer einzigen ausführbaren
  Datei gebaut. Einzige optionale Laufzeitkomponente ist SAPs CommonCryptoLib
  (`sapcrypto`), und auch nur bei Verwendung von SNC.

Dieses Repository ist die Kundendistribution von erpl-proto der
[DataZoo GmbH](https://data-zoo.de). Es enthält den Quellcode der
Bibliotheks-Crates in der jeweils veröffentlichten Fassung, ein Tag pro Release.

## Inhalt

| Crate | Zweck |
|---|---|
| `erpl-proto` | Der Client (und ein RFC-Server). Verbinden, anmelden, Funktionsbausteine aufrufen, Tabellen lesen. Features: `snc`, `async`, `wsrfc`. |
| `erpl-proto-wire` | Der Protokollkern ohne I/O. Wird von `erpl-proto` eingebunden; direkte Verwendung ist selten nötig. |
| `erpl-proto-snc` | SNC (Secure Network Communications) über SAPs CommonCryptoLib, zur Laufzeit geladen. Wird über das Feature `snc` eingebunden. |
| `erpl-proto-arrow` | Liefert Tabellenlesezugriffe als Apache-Arrow-Record-Batches. Optional. |

Funktionsumfang: Anmeldung per Passwort und per SNC (auch Single Sign-on),
Funktionsaufrufe mit ABAP-Ausnahmen, Strukturen und Tabellen, Lesen mit
`RFC_READ_TABLE` inklusive Paging, ein Verbindungspool, transaktionaler und
queued RFC (tRFC/qRFC), Lastverteilung über den Message-Server, SAProuter, RFC
über WebSocket (Feature `wsrfc`) sowie das Bedienen eingehender Aufrufe als
registrierter RFC-Server.

## Unterstützte Plattformen

| Plattform | Geprüft durch |
|---|---|
| Linux x86_64 | Build und Tests bei jedem Release |
| Windows x64, MSVC-Toolchain (`x86_64-pc-windows-msvc`) | Build (inklusive SNC) und Tests bei jedem Release |
| macOS (Apple Silicon und Intel) | Build und Tests in der Entwicklungs-CI von DataZoo |
| Linux arm64 | Compile-Prüfung in der Entwicklungs-CI von DataZoo |

Mindestversion von Rust: **1.85**.

## Schnellstart

In `Cargo.toml` eintragen:

```toml
[dependencies]
erpl-proto = { git = "https://github.com/DataZooDE/erpl-proto-dist", tag = "vYYYY.M.D" }
```

`vYYYY.M.D` durch ein Tag von der
[Release-Seite](https://github.com/DataZooDE/erpl-proto-dist/releases) ersetzen.
Danach:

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
let result = conn.invoke("STFC_CONNECTION", &[("REQUTEXT", "Hallo")])?;
println!("{}", result.get("ECHOTEXT").unwrap_or_default());
```

## Dokumentation

Die Dokumentation ist auf Englisch:

- [Getting started](docs/getting-started.md): Abhängigkeit, Verbindungsparameter, ein vollständiges Beispiel
- [SNC und Single Sign-on unter Windows](docs/snc-windows.md): SAP Secure Login Client
- [Troubleshooting](docs/troubleshooting.md): die häufigsten Fehlermeldungen und Wire-Tracing
- [Versionierung und Upgrades](docs/versioning.md)
- [Die Lizenz in einfachen Worten](docs/licence.md)
- [Changelog](CHANGELOG.md)

Die API-Referenz entsteht aus dem Quellcode:
`cargo doc -p erpl-proto --features snc --open`.

Kommentare im Quellcode verweisen gelegentlich auf `docs/spec/` und
`captures/`. Diese gehören zum Entwicklungs-Repository von DataZoo
(Protokollspezifikation und deren Belege) und sind nicht Teil dieser
Distribution.

## Lizenz

erpl-proto steht unter der **Business Source License 1.1** (siehe
[LICENSE](LICENSE)). Kurz gefasst: Der produktive Einsatz innerhalb der eigenen
Organisation ist erlaubt, auch in selbst entwickelten Anwendungen, die intern
betrieben werden. Wer erpl-proto Dritten als Teil eines gehosteten oder
eingebetteten Produkts anbietet, benötigt eine kommerzielle Lizenz von
DataZoo. Jede Version wird zu ihrem Change Date unter MPL 2.0 verfügbar.
Details in [docs/licence.md](docs/licence.md); maßgeblich ist allein `LICENSE`.

erpl-proto steht in keiner Verbindung zur SAP SE und wird von ihr weder
unterstützt noch empfohlen. „SAP“, „ABAP“ und „NetWeaver“ sind Marken der SAP SE.

## Support

- Fragen und Fehlermeldungen: [GitHub-Issues](https://github.com/DataZooDE/erpl-proto-dist/issues)
- Alles, was nicht öffentlich sein soll (Systemdetails, Traces, Lizenzfragen): contact@data-zoo.de
- Sicherheitslücken: siehe [SECURITY.md](SECURITY.md)
