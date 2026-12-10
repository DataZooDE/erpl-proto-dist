# Security policy

## Reporting a vulnerability

1. **Open an issue** in this repository:
   <https://github.com/DataZooDE/erpl-proto-dist/issues>. Describe the
   problem and the affected release tag.
2. If you cannot use GitHub, email **contact@data-zoo.de**.

Issues in this repository are public. Do not post credentials, host names,
wire traces or data from your SAP system in an issue: describe the problem
there, and send such details by email to contact@data-zoo.de. If you think the
details themselves would let others exploit the problem before it is fixed,
email first.

## Supported versions

Security fixes are released as new tags. Only the newest release receives
fixes; upgrade to it (see [docs/versioning.md](docs/versioning.md)).

## Scope

erpl-proto implements the client and server side of SAP RFC. Reports about
erpl-proto's own code are in scope, for example memory safety, handling of
malformed replies, credential handling, or SNC/TLS protection that is weaker
than requested. Vulnerabilities in SAP systems or in SAP's CommonCryptoLib
should be reported to SAP.
