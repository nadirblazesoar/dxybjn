# post-quantum-boxcar: configuration reference

A config is one TOML file, or a single listener from environment variables, or both (the env listener
comes after the file's listeners). Values are **paths, never inline key material**: an inline PEM is
refused before and after `${VAR}` expansion. Unknown keys are refused by count and line, without their
names. One bad listener stops startup: no listener starts (exit 2).

Default file: `/etc/lattice-sidecar/sidecar.toml`, or the path in `LATTICE_SIDECAR_CONFIG`.
Validate any change with `--check` before you apply it.

## Schema versions

- This build reads **`config_version = 2` only**. v2 is v1 with service names required and locked:
  every inbound listener has a `service_name`, enrolled in a signed record before it starts (see
  "Service names"). The lock has no off switch.
- A v1 file (`config_version = 1`) and a v0 file (no `config_version`) are refused, exit 2, with a
  one-line upgrade note. So are the v0 env variables `LATTICE_SIDECAR_PROFILE` and
  `LATTICE_SIDECAR_HYBRID`, and the v0 keys `profile` and `hybrid` in a v2 file. There is no fallback
  and no opt-out flag. See "Upgrading to v2" below.
- This build logs no `config_deprecated` (the event is not in this build: there is no v0 path left to
  warn about). The rc1 v0-compat path, and with it the internal `cnsa2-v0compat` profile (pure
  `MLKEM1024`, a flat group list), is gone; PROFILES.md.

## Field reference

Kinds: `enum`, `bool`, `int_range` (these may be printed in logs and `/about`), and `string`, `path`,
`path_list`, `pin_list`, `addr` (these are not printed as config values). An `allowed_peers` entry is
not printed: an accepted peer is logged by the index of its entry (`peer_pin_index`, SECURITY.md,
"What is logged"). Of an `addr`, the transport and port are printed, not the host or path.
`crypto_profile` is a `string`: a custom profile's name is never printed (it shows as `custom[i]`); a
built-in profile's name is reported in `starting`, in `/about` and in the handshake events
(`crypto_profile`) as the profile in use, not as the config value. The kind column is checked against
the field registry by the doc test. "Reload" says whether a change applies on reload (SIGHUP, or the
file watch) without a restart (yes), or is refused with `reload_requires_restart` (restart).

| key | kind | env variable | default | reload | notes |
|---|---|---|---|---|---|
| `config_version` | int_range | - | required | restart | `2`. Missing (v0) or `1` is refused with the upgrade note. |
| `admin.listen` | addr | `LATTICE_SIDECAR_ADMIN` | `127.0.0.1:9901` | restart | `host:port`, or `off`. |
| `reload.on_sighup` | bool | - | `true` | yes | |
| `reload.watch_files` | bool | `LATTICE_SIDECAR_RELOAD_WATCH` | `false` | yes | Polls the content hash of the `cert`, `key`, `classical_cert`, `classical_key` and `trust` files. It also polls the enrolment record and its signature. For a listener whose `allowed_peers` is a pin file it compares the loaded pin set, not the file's hash: an edit that leaves the pin set the same (a comment, a reordering) does not reload. Inline `allowed_peers` lists in the TOML file are not watched: send SIGHUP or restart. See "Reload" below. |
| `reload.watch_interval` | int_range | - | `30` | yes | Seconds, 5..3600. |
| `listener.name` | string | `LATTICE_SIDECAR_NAME` | none | yes | Duplicate check only; never printed. |
| `listener.mode` | enum | `LATTICE_SIDECAR_MODE` | `inbound` | restart | `inbound` or `outbound`. |
| `listener.listen` | addr | `LATTICE_SIDECAR_LISTEN` | required | restart | `host:port` or `unix:/path`. |
| `listener.upstream` | addr | `LATTICE_SIDECAR_UPSTREAM` | required | restart | `host:port` or `unix:/path`. |
| `listener.crypto_profile` | string | `LATTICE_SIDECAR_CRYPTO_PROFILE` | `cnsa2` | restart | `cnsa2`, `web-compatible`, `custom:<name>`. See PROFILES.md. |
| `listener.classical_fallback` | bool | `LATTICE_SIDECAR_CLASSICAL_FALLBACK` | `false` | restart | See LIMITS.md item 4. |
| `listener.cert` | path | `LATTICE_SIDECAR_CERT` | none | yes | PQ identity slot. |
| `listener.key` | path | `LATTICE_SIDECAR_KEY` | none | yes | PQ identity slot. Encrypted keys are refused. |
| `listener.classical_cert` | path | `LATTICE_SIDECAR_CLASSICAL_CERT` | none | yes | Classical identity slot. |
| `listener.classical_key` | path | `LATTICE_SIDECAR_CLASSICAL_KEY` | none | yes | Classical identity slot. |
| `listener.web_pq_cert` | bool | `LATTICE_SIDECAR_WEB_PQ_CERT` | `false` | yes | `web-compatible` (or a custom profile based on it) inbound only. Off: the listener serves its classical certificate, and setting `cert`/`key` is a config error. On: the PQ identity slot is served too, so a client that offers ML-DSA (stock Chrome 158+ does) is sent the ML-DSA certificate and refuses it unless it trusts your ML-DSA CA; `starting` then carries a warning. Refused on outbound listeners and under `cnsa2`. See PROFILES.md, "Server certificate on web-compatible". |
| `listener.trust` | path_list | `LATTICE_SIDECAR_TRUST` | none | yes | CA files, or `"system"` (web-compatible outbound only). |
| `listener.allowed_peers` | pin_list | `LATTICE_SIDECAR_ALLOWED_PEERS` | none (no pinning) | yes | SHA-384 SPKI pins, file or list. Leave the key out (or `LATTICE_SIDECAR_ALLOWED_PEERS` unset) for no pinning. An empty allowlist is an error: a pin file with no pins, `allowed_peers = []`, `allowed_peers = ""`, a `${VAR}` that expands to nothing, and `LATTICE_SIDECAR_ALLOWED_PEERS` set but empty are all refused as a config error. This is the one environment variable where set-but-empty is not the same as unset. |
| `listener.service_name` | string | `LATTICE_SIDECAR_SERVICE_NAME` | required (inbound) | restart | **Inbound only; required on every inbound listener.** The DNS name browsers and peers use for this service; never printed. No port, no IP literal, no wildcard; two listeners may not share a name or nest one in the other. Every served leaf's SAN must contain it, and it must be enrolled. Refused on an outbound listener. See "Service names" below. |
| `listener.server_name` | string | `LATTICE_SIDECAR_SERVER_NAME` | the upstream host | restart | Outbound only. |
| `listener.handshake_timeout` | int_range | - | `10` | yes | Seconds, 1..120. |
| `listener.max_connection_age` | int_range | `LATTICE_SIDECAR_MAX_CONNECTION_AGE` | `0` (off) | yes | Seconds. Closes a link after this age. |
| `listener.profile` | enum | `LATTICE_SIDECAR_PROFILE` | none | restart | **v0 key: refused** (use `crypto_profile`). Registered so the secret scan still plants into it. |
| `listener.hybrid` | bool | `LATTICE_SIDECAR_HYBRID` | none | restart | **v0 key: refused** (use `classical_fallback`). |
| `profile.*.base` | enum | - | required | yes | `cnsa2` or `web-compatible`. |
| `profile.*.groups` | enum | - | from `base` | yes | Each name is checked against the running OpenSSL. |
| `profile.*.sigalgs` | enum | - | from `base` | yes | As above. |
| `profile.*.ciphersuites` | enum | - | from `base` | yes | As above. |
| `profile.*.allow_pure_pq` | bool | - | `false` | yes | Admits `MLKEM*` groups with no classical half. |
| `services.record` | path | - | `/etc/lattice-sidecar/pki/enrolled-services.json` | restart | The enrolment record (JSON); its ML-DSA-87 signature is `<record>.sig`. The lock is always on; the `[services]` table only moves its files. An empty value is refused. |
| `services.verify_key` | path | - | `/etc/lattice-sidecar/pki/enrolment-mldsa87.pub` | restart | ML-DSA-87 public key (PEM `PUBLIC KEY`) that verifies the record. Any other key type is refused. |
| `services.signing_key` | path | - | none | restart | ML-DSA-87 private key, read only by `service enroll` and `service rename` (or give it with `--signing-key`); never read at start. Do not mount it into the running container. |
| `env.LATTICE_SIDECAR_OPENSSL` | path | `LATTICE_SIDECAR_OPENSSL` | `openssl` | restart | Env only. The OpenSSL CLI (>= 3.5) that signs and verifies the enrolment record. |
| `env.LATTICE_SIDECAR_CONFIG` | path | `LATTICE_SIDECAR_CONFIG` | `/etc/lattice-sidecar/sidecar.toml` | restart | Env only. |

`LATTICE_KEM_MODE` is not a config key: `768` refuses every listener on `cnsa2` (exit 3),
`web-compatible` is not affected.

## Service names

Browsers scope cookies by host name, not port. Two services on one host told apart only by port share
cookies: an admin cookie set by one is sent to the other. So every inbound listener has its own
`service_name` (required since config v2) and a leaf certificate for that name. Validation refuses:

- a name that is an IP literal, or that a browser reads as one (a numeric last label such as `127.1`);
- a name with a port, or a wildcard;
- two listeners with the same name (including names that differ only in case or a trailing dot), and two
  listeners whose names nest (`example.org` and `notes.example.org`: a cookie set for the parent domain
  reaches the child);
- an inbound listener without `service_name`, and `service_name` on an outbound listener;
- at start and reload: a served leaf (the `cert` and/or `classical_cert` the listener serves) whose
  subjectAltName does not contain the name. A wildcard SAN does not count.

Boxcar cannot stop two different services from sharing cookies on purpose through a `Domain` attribute
on a common parent domain; use names that share no parent domain you do not control.

### The lock (always on)

Every inbound listener's name is issued once, at enrolment, and locked. The lock cannot be switched
off. `[services]` only says where its files are; leave it out for the defaults:

```toml
[services]
record = "/etc/lattice-sidecar/pki/enrolled-services.json"       # default; signature: <record>.sig
verify_key = "/etc/lattice-sidecar/pki/enrolment-mldsa87.pub"    # default
signing_key = "/path/off/the/host/enrolment-mldsa87.key"         # no default; service commands only
```

The defaults sit in the `pki` directory the compose files and the systemd unit already mount
read-only, so the running sidecar can read the record but not change it. Under systemd
(`LoadCredential=`) set `record` and `verify_key` to `${CREDENTIALS_DIRECTORY}/pki_enrolled-services.json`
and `${CREDENTIALS_DIRECTORY}/pki_enrolment-mldsa87.pub`. A config with no inbound listener reads no
record.

- `service enroll <listener> [--init] [--signing-key PATH]` (by the listener's `name` key) writes an
  entry to the record:
  the service name, the upstream, the listener port, the SHA-256 of each served leaf and the time. The
  record is JSON; `<record>.sig` is a detached ML-DSA-87 signature over its exact bytes. `--init`
  creates the first record; without it a missing record is an error, because a lost record also loses
  its tombstones. Enrolling the same listener again (same name, same upstream) updates its leaf: do
  this after a certificate renewal, before the reload that serves the new leaf (with the file watch on,
  the record and its signature are watched too, so the watch reloads again once you have enrolled).
  If you change only a listener's `name` key, enrolling it under the new `name` moves its entry (same
  service name and upstream only).
- At `--check`, start and every reload Boxcar builds every listener's TLS context, then verifies the
  signature, then refuses (fail closed, exit 2 at start, `reload_failed` on reload) when the record is
  missing, an inbound listener is not enrolled, or its name, upstream or served leaf differs from its
  entry. The log line names the listener and field, not the values, and says how to run
  `service enroll`. Nothing listens before this check has passed.
- `service rename <old> <new>` is the only way to change a name. First set `service_name = <new>` and
  install a leaf for `<new>` only (not the old leaf, and not naming `<old>`); then run the command. It
  writes a new record version and tombstones `<old>`. A tombstoned name is never enrolled to a different
  upstream. A service that moves to a new upstream gets a new name the same way.
- `service list` verifies the record and prints the enrolled table and the tombstones. Its output holds
  names and upstream addresses: do not paste it publicly.

Check a record by hand with any OpenSSL >= 3.5:

```sh
openssl pkeyutl -verify -rawin -pubin -inkey enrolment-mldsa87.pub \
    -in enrolled-services.json -sigfile enrolled-services.json.sig
```

Make the key pair with `openssl genpkey -algorithm ML-DSA-87 -out enrolment-mldsa87.key` and
`openssl pkey -in enrolment-mldsa87.key -pubout -out enrolment-mldsa87.pub`. Keep the private key off the
host that runs the sidecar when you can; the running sidecar needs only the public key. A change to
`[services]` or to a `service_name` needs a restart.

### Upgrading to v2

A v1 or v0 config is refused with this line (exit 2):

```
config.config_version (line 1): is 1: this build reads config_version = 2 only: set it, give every inbound listener a service_name and enrol them (`post-quantum-boxcar service enroll --init <listener name>`); see CONFIG-REFERENCE.md, "Upgrading to v2"
```

1. Set `config_version = 2`. In a v0 file replace `profile = "hybrid"` with `crypto_profile = "cnsa2"`
   and `classical_fallback = true`, and `profile = "pqc-only"` (or `hybrid = false`) with
   `crypto_profile = "cnsa2"`. A v0 file had no default admin listener; v2 listens on `127.0.0.1:9901`
   unless `[admin] listen = "off"`.
2. Give every inbound listener a `service_name` that its served leaf's SAN contains.
3. Make the enrolment key pair (below), put the `.pub` in the pki directory (or set
   `services.verify_key`), and keep the `.key` off the host.
4. Enrol: `post-quantum-boxcar service enroll --init <first listener> --signing-key <key>`, then
   `service enroll <listener> --signing-key <key>` for each other inbound listener. In the image:
   `docker run --rm -v ./pki:/etc/lattice-sidecar/pki -v ./sidecar.toml:/etc/lattice-sidecar/sidecar.toml:ro
   -v <dir with the key>:/keys:ro <IMAGE> service enroll --init <listener> --signing-key /keys/enrolment-mldsa87.key`
   (the pki directory is writable for this one command only).
5. `--check`, then start.

## Environment-only listener

With no file, or in addition to one, a single listener can come from `LATTICE_SIDECAR_*` variables
(see the env column above). It is a v2 listener: an inbound one needs `LATTICE_SIDECAR_SERVICE_NAME`,
and its record is read from `[services]` in the file or, with no file, from the default paths. The v0
variables (`_PROFILE`, `_HYBRID`) are refused with the upgrade note. `${VAR}` is expanded once inside
the file.

Variables that start with `LATTICE_SIDECAR_TEST` are for the test suite only; never set them in
production.

## Reload

A reload is triggered by SIGHUP (unless `reload.on_sighup = false`) or, with `reload.watch_files =
true`, by the file watch, which polls every `watch_interval` seconds. The watch reloads on a change of
the content (SHA-384) of a `cert`, `key`, `classical_cert`, `classical_key` or `trust` file, or of the
enrolment record or its signature (when there is an inbound listener), or, for a
listener whose `allowed_peers` is a pin file, on a change of the loaded pin set (the config is loaded
again to compare; the pin file is not hashed, so an edit that leaves the pin set the same, such as a
comment or a reordering, does not reload). Inline `allowed_peers` lists in the TOML file are not
watched, and neither is the rest of the config file: after editing them, send SIGHUP or restart. A
reload, however triggered, reads the whole config again and checks it as a whole:

- One error refuses the whole reload (`reload_failed`); the previous generation keeps serving (FC7).
- A change to a field marked "restart" above, a listener added or removed, or a change of `admin`, is
  refused with `reload_requires_restart`; nothing is applied.
- Otherwise every listener's TLS context is rebuilt and swapped in at once (`reload_ok`, the
  `generation` counter goes up by one; `/ready` and `/about` show it). New handshakes use the new
  generation; a live connection keeps the one it was accepted under, so a cert, key or trust change
  does not drop it (LIMITS.md item 8).
- A pin removed from `allowed_peers` closes the live connections it admitted (`peer_revoked`, then
  `conn_closed` with `closed_by` `reload_revoked`; FC8).

Run `--check` on the new config before you reload.

## Admin endpoints

Plain HTTP, GET and HEAD only, loopback by default.

| path | returns |
|---|---|
| `/health` | 200 `{"status":"ok"}` while the process is up. |
| `/ready` | 200 `{"ready":true,"generation":N}` when every listener is bound; else 503 with `"ready":false`. |
| `/about`, `/version` | name, version, OpenSSL version, profiles, per-listener public summary, counters, generation, last reload, days to cert expiry. |



---

[📡 free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
