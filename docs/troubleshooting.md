# Troubleshooting

Every failure is an `erpl_proto::Error`. Its `Display` text is what you see in
logs; the sections below are ordered by when the error happens: connecting,
logging on, SNC, calling.

## Connecting

### `I/O error: ... Connection refused` / `No connection could be made` (os error 111 / 10061)

Nothing listens on the port. Check:

- **host**: the application server, reachable from this machine.
- **sysnr**: two digits. The port is `33` + `sysnr` (`48` + `sysnr` with SNC).
  A value that is not a number silently becomes `00`.
- The **gateway** port, not the dispatcher (`32NN`, used by SAP GUI). Firewalls
  are often open for `32NN` only.
- With SNC, that `48NN` is open as well.

Test the port from the same machine:
`Test-NetConnection sap.example.com -Port 3300` (PowerShell) or
`nc -vz sap.example.com 3300`.

### `I/O error: ... timed out` (os error 10060 / 110) while connecting

A firewall drops the packets. Same checks as above. `connect_timeout`
(default 30 s) controls how long the client waits.

### `gateway: partner 'host:sapgwNN' not reached (from ...)`

The gateway answered, but could not route the logon to the instance the client
asked for. The client announces the host and system number from
`ConnectionParams`, and the gateway routes to exactly that.

- `sysnr` does not match the instance whose gateway you reached, for example
  because `port` points at another instance's gateway, or a port forward / load
  balancer sits in between. Set `sysnr` to the real instance number.
- `host` is a name the gateway cannot resolve to itself (e.g. an alias or a
  NAT address). Try the server's own host name.

With a message server, the server may report an internal host name: pass the
reachable name as `host_override` to `Connection::open_load_balanced`.

### `RFC_PRO field at offset 0 is truncated`

The server answered with something that is not an RFC message, almost always
a gateway error in plain text that this release did not recognise. Earlier
releases reported `partner ... not reached` this way. Check `host` and `sysnr`
as above. If they are right, send us a wire trace (see below).

## Logging on

### `logon refused by the server (status 0x..): Name or password is incorrect (repeat logon)`

Wrong user, password or **client**. The text after the colon is the server's
own, e.g. `User is locked. Please notify the person responsible`, or
`Password logon no longer possible - too many failed attempts`.

Each wrong password counts towards the user's lock limit. Do not retry
automatically in a loop.

### `the server ended the logon: error during logon (00024)`

The logon had **no user or no password**. Check that the environment variables
or configuration your program reads are set in the context it runs in (a
service or scheduled task has a different environment than your shell).

### Logon works in SAP GUI but not here

- SAP GUI may log on with SNC/SSO, while your program uses a password, or the
  other way round.
- The user type (SU01, tab *Logon data*): a *Reference* user cannot log on at
  all. For a technical account, a *System* or *Communication* user is usual.
- `lang` must be a language installed on the system.

## SNC

See [snc-windows.md](snc-windows.md) for the setup. SNC errors start with
`SNC:` and end with the SNC library's own explanation of the status code; that
explanation is the useful part.

### `SNC: cannot load the GSS-API library <path>: ...`

- The path is wrong, or names a directory rather than `sapcrypto.dll`.
- The library is 32-bit (`Program Files (x86)`) and your program is 64-bit.
  On Windows the detail reads `Windows error 193`.
- `Windows error 126`: the DLL or one of its dependencies was not found.

### `GSS_S_DEFECTIVE_TOKEN`, or `... Server does not trust my certificate path`

The server did not accept the client's credential.

- With Secure Login Client: SLC has no active credential for this Windows user
  (log on in SLC, then retry), or the server does not trust the certificate
  authority that issued it. The second needs your SAP Basis team (STRUST, SNC
  PSE).
- With a PSE file: `SECUDIR` is not set for the user that runs the program, or
  points to a directory without the PSE/credentials. This gives the same
  status as a protocol problem, so check `SECUDIR` first.
- If neither applies, send us the error text and a wire trace.

### Logon over SNC is refused although SNC is established

The SNC identity is not mapped to an SAP user: SU01, tab *SNC*, for that user,
or table `USRACL`. Also check that `partner_name` is exactly the server's SNC
name, including the `p:` prefix.

## Calling

### `ABAP exception <KEY>: <text>`

The function module raised an exception. `key` is the exception's name as the
module declares it, e.g. `TABLE_NOT_AVAILABLE` from `RFC_READ_TABLE`. The
connection stays usable.

If the error's `dump` field is `true`, the failure was an ABAP `MESSAGE` or a
runtime error (short dump, see ST22). The server has then **ended the
session**: open a new connection before the next call.

Common ones:

- `NOT_AUTHORIZED`, or text such as `No RFC authorization for function ...`:
  the user lacks the authorization (object `S_RFC`, or `S_TABU_DIS` for table
  reads). Your SAP Basis team can check with SU53.
- `DATA_BUFFER_EXCEEDED` from `read_table`: the selected columns are wider
  than `RFC_READ_TABLE` can return in one row (512 characters). Select fewer
  columns in `ReadTableOptions::fields`.
- `TABLE_NOT_AVAILABLE`: the table name is wrong or not a transparent table.

### `I/O error: ... timed out` / `would block` during a call

The function module ran longer than `io_timeout` (default 60 s). Raise it in
`ConnectionParams`, or on an open connection with `set_io_timeout`.

### `the server returned an empty reply during ...`

The server rejected the request as malformed. This is a bug on our side:
please send us a wire trace.

## Wire tracing

Set the environment variable `SAPRFC_TRACE_WIRE` (any value) and run the
program again. Every record sent and received is written to **stderr**, with
the protocol fields listed by name.

```powershell
$env:SAPRFC_TRACE_WIRE = "1"
.\your-program.exe 2> rfc-trace.txt
```

```sh
SAPRFC_TRACE_WIRE=1 ./your-program 2> rfc-trace.txt
```

**Before you send a trace to us, read it.** Only the password field is
redacted. Everything else is in clear text, including:

- host names and IP addresses, system ID, client, system number
- the SAP user name, SNC names and certificate subjects
- the function modules called and **all parameter values and table rows**:
  business data, personal data, prices, anything the call returned

Replace what you cannot share with placeholders of the same shape (e.g.
`HOST1`, `USER1`), and prefer a trace of a minimal call, e.g. `STFC_CONNECTION`,
that shows the same error. Send traces by email to contact@data-zoo.de, not in
a public issue.
