# BOXCAR-SERVICE-NAME-LOCK-V0: report

Builder job `boxcar-service-name-lock-v0`, 2026-12-12. Committed on `builder/boxcar-service-name-lock-v0`. The
packet names branch `service-name-lock-v0`; it pointed at the same commit (7ad02dd), and the job said to commit on the
builder branch. Not pushed.

## What was built

| packet item | where | state |
|---|---|---|
| 1. `service_name` per listener; refuse missing / duplicate / same cookie scope / IP literal | `config.py` (`service_name_norm`, `cookie_scope_clash`, `_services`, the check in `load`) | done, but see decision 1 |
| 2. `service enroll <listener>` writes `enrolled-services.json` (name, upstream, listener port, leaf SHA-256, enrolled_at) signed with ML-DSA-87; start refuses on name / upstream / leaf drift or a bad signature | `services.py` (`enroll`, `write_record`, `read_record`, `check`); `reload.build_generation` calls `services.check` | done |
| 3. Start refuses a served leaf whose SAN lacks the name | `services.check_leaf_names`, `der.san_dns_names` | done |
| 4. `service rename <old> <new>` (needs a new leaf, new record version, tombstone); `service list` | `services.rename`, `services.table`, `__main__.main` dispatches `service ...` | done |
| 5. Tests + docs | `tests/test_service_name_lock.py` (47 cases); README "Service names"; CONFIG-REFERENCE rows and a "Service names" section; CHANGELOG `[Unreleased]` | done |

How it works:
- **Config.** `service_name` (v1, inbound only, env `LATTICE_SIDECAR_SERVICE_NAME`) is normalized to lower case with
  no trailing dot. It is refused when it is an IP literal (v4, v6, bracketed, or a numeric or `0x` last label that a
  browser parses as IPv4, e.g. `127.1`), carries a port, is a wildcard, or is not a DNS name. Two listeners are refused
  when their names are equal after normalization. That covers the "same host, different port" case: the listen
  ports differ but the name does not. Two listeners are also refused when one name nests in the other
  (`example.org` and `notes.example.org`), because a Domain cookie of the parent reaches the child. A new
  `[services]` table (`record`, `verify_key`, `signing_key`) turns the lock on. Once it is set, every inbound listener
  needs a name.
- **Record.** JSON (`record`, `version`, `written_at`, `services[]`, `tombstones[]`), with a detached raw ML-DSA-87
  signature over its exact bytes in `<record>.sig`. Signing and verifying run the OpenSSL CLI the image already ships
  (`LATTICE_SIDECAR_OPENSSL`, default `openssl`, must be >= 3.5). Any OpenSSL 3.5 checks it with
  `openssl pkeyutl -verify -rawin -pubin -inkey <pub> -in <record> -sigfile <record>.sig`, and a test does exactly
  that. `verify_key` must be an ML-DSA-87 `PUBLIC KEY`: ML-DSA-65, P-384 or a private key are refused.
  `signing_key` must be the private half of `verify_key`. Only `enroll` and `rename` read `signing_key`, never start.
  The record is read once and the same bytes are verified (from a private temp copy) and then parsed, so the file
  cannot be swapped between the two steps. A record that is signed but malformed is still refused.
- **Start / --check / reload.** `services.check(cfg)` runs at the top of `build_generation`, so all three paths
  refuse with exit 2 and one `config_error` line, or `reload_failed` on reload, with the previous generation still
  serving. It refuses: a leaf SAN that does not contain the name (any listener with a name, lock on or off; exact
  dNSName match only, so a wildcard SAN does not count); a missing record or signature; a signature that does not
  verify; an unenrolled inbound listener; and a name, upstream or served-leaf SHA-256 that differs from the entry.
  Entries are keyed by the listener's `name`. Error text names `listener[i].field (line n)`, never values or paths.
  A change to `service_name` or to `[services]` on reload is `reload_requires_restart`.
- **Commands.** `enroll` needs `--init` to create the first record, because a lost record also loses its tombstones.
  Re-enrolling the same listener with the same name and upstream updates its leaf, which is what you do after a
  certificate renewal. A different name is told to use `rename`. A different upstream is refused, and the service has
  to take a new name through `rename`. A name that clashes with another listener's entry, or that is tombstoned for a
  different upstream, is refused. `rename` needs four things: the config already holds `<new>`; the served leaf's SAN
  contains `<new>` and not `<old>`; no served leaf fingerprint is reused from the old entry; `<new>` is free. It
  appends a tombstone `{service_name, upstream, tombstoned_at, renamed_to}` and bumps the version. A tombstoned name
  can return only to the upstream it was tombstoned with. `list` verifies first, then prints the table and the
  tombstones. The commands never echo their arguments, and usage errors exit 64 as the main CLI does.

## Decisions for Ron

1. **The lock is opt-in (`[services]`), not mandatory for every listener.** Item 1 says a missing name is refused. A
   mandatory name in every v1 config would break every rc1 deployment, the demo, the v0-compat promise ("every v0
   rule stays"), and most of the 741 existing tests. So: with `[services]` a missing name is refused. Without it,
   the name is optional, but the IP / port / duplicate / nesting / SAN checks still apply to any listener that sets
   one. Making it mandatory later is one condition in `config._services` plus a config-schema bump. Your call.
2. **Inbound only.** Cookies are a browser-to-server matter. `service_name` on an outbound listener is a config error.
3. **Listener port is recorded but not enforced.** The packet lists name, upstream and leaf as the refusals, and a
   port does not change the cookie scope. Moving the listen port needs a re-enrol, not a rename.
4. **Nested names are refused** (parent/child), which goes past the packet's "differing only by port". Siblings that
   share a parent domain (`a.example.org`, `b.example.org`) are allowed. A service can still set
   `Domain=example.org` cookies on purpose; Boxcar cannot stop that. This is documented.
5. **Rollback is not detected.** Restoring an older, validly signed record together with an older config passes.
   Anyone who can do that can also delete `[services]`. A minimum record version pinned somewhere outside the
   config would close it. Not built.
6. `service list` prints names and upstream addresses: that is what it is for. It is an operator command, not a log
   line or an endpoint. The docs say not to paste its output publicly.

## Tests

Environment: Python 3.15.2 with OpenSSL 3.5.10 (the `ssl` module) and an OpenSSL 3.5.4 CLI
(`LATTICE_TEST_OPENSSL`, `LATTICE_SIDECAR_OPENSSL`), run in the foreground from `sidecar/`.

Full suite: **788 passed, 5 failed, 3 skipped, 4 xfailed** (3m21s). Baseline before any change, same machine:
741 passed with the **same 5 failures**, all environmental and unrelated:
- `test_key_material` x2: glibc says "File name too long", the test expects musl's "Filename too long" (Alpine image);
- `test_fc10_v1_trust_system_hostname_check`, `test_trust_system_parses_the_image_bundle`: no system CA bundle for this
  Python build;
- `test_release_healthcheck[200-0]`: healthcheck process probe on this host.

New file `tests/test_service_name_lock.py`, 47 cases, all pass:

| refusal / behaviour | tests |
|---|---|
| missing name under `[services]` | `test_lock_needs_a_name_on_every_inbound_listener` |
| duplicate name | `test_duplicate_name_refused`, `test_case_and_trailing_dot_are_the_same_cookie_scope` |
| same host, differing only by port | `test_names_differing_only_by_port_share_a_cookie_scope` |
| nested names | `test_nested_names_share_a_cookie_scope` |
| IP literal | `test_ip_literal_refused[192.0.2.10, [2001:db8::1], 2001:db8::1, 127.1, 10.0.0.0x1, 0x7f.1]` |
| not a DNS name / wildcard / empty | `test_not_a_dns_name_refused[4]` |
| outbound, v0 file | `test_outbound_and_v0_refuse_service_name` |
| `[services]` needs record + verify_key | `test_services_table_needs_record_and_key` |
| lock off: names optional, still checked | `test_without_lock_names_are_optional_and_checked` |
| leaf SAN lacks the name (incl. wildcard leaf) | `test_leaf_san_must_contain_the_name`, `test_san_reader` |
| enrol, start, OpenSSL CLI verifies the record | `test_enroll_then_start_and_openssl_verifies` |
| key paths never in output | `test_key_paths_never_in_output` |
| first record needs `--init` | `test_first_record_needs_init` |
| unenrolled listener / missing record | `test_start_refuses_unenrolled_listener`, `test_start_refuses_missing_record` |
| name / upstream / leaf differ from entry | `test_start_refuses_changed_name`, `test_start_refuses_changed_upstream`, `test_start_refuses_changed_leaf_until_reenrolled` |
| enrol refuses drift and clashes | `test_enroll_refuses_name_or_upstream_change`, `test_enroll_refuses_a_name_another_listener_holds` |
| signature tamper | `test_tampered_record_refused` (record edited to point the name at another upstream; one byte appended), `test_tampered_or_missing_signature_refused` (bit flip, truncation, missing), `test_record_signed_by_another_key_refused`, `test_malformed_but_signed_record_refused` |
| no key-type downgrade | `test_verify_key_must_be_mldsa87[small (ML-DSA-65), ec (P-384)]`, `test_signing_key_must_match_verify_key` |
| rename + tombstone | `test_rename_tombstones_old_name`, `test_rename_needs_config_and_a_new_leaf`, `test_tombstoned_name_never_enrolled_to_another_upstream`, `test_tombstoned_name_back_to_its_own_upstream` |
| list | `test_list_shows_the_enrolled_table`, `test_no_lock_table_for_service_commands` |
| CLI usage errors don't echo | `test_usage_errors_do_not_echo` |
| real process: fail closed at start, one log line | `test_start_fails_closed_with_one_log_line` |
| real process: reload refuses tamper, name change is restart-only | `test_reload_refuses_a_tampered_record` |
| secret-in-config scan | `test_secret_scan_clean_with_the_lock` (planted secrets in service_name, all three `[services]` paths, `${VAR}` forms and `LATTICE_SIDECAR_OPENSSL`, across `--check`, a real start, enroll / list / rename and their errors, redaction off) |

Secret-in-config scan still clean: the I-4 gate `tests/conformance/test_no_secrets.py::test_no_secrets` iterates
`config.FIELD_REGISTRY`, so it now also plants into `listener.service_name`, `services.*`, `LATTICE_SIDECAR_SERVICE_NAME`
and `LATTICE_SIDECAR_OPENSSL`. It passes. Mutation check: with `services.check` removed from `build_generation`, 14
of the new tests fail.

Changed existing tests: `test_config_v1.py` now accepts the `services` registry head and pins
`_SERVICES_KNOWN`. The docs tests pass with the new CONFIG-REFERENCE rows.

## PQ downgrade check

**No change weakens PQ protection.** No profile, group, sigalg, cipher suite, TLS version or curve was touched
(`profiles/builtin.toml`, `profile.py` and `tlsctx.py` are unchanged). ML-KEM-1024 and ML-DSA-87 stay where they were,
and ML-KEM-768 is not made a default anywhere. No classical curve other than P-384/P-521 is added, and there is no
EdDSA and nothing below TLS 1.3. The one new signature, on the enrolment record, is ML-DSA-87 only. A verify key of
any other type is refused; the tests cover ML-DSA-65 and P-384.

## Files

`sidecar/lattice_sidecar/services.py` (new), `config.py`, `der.py`, `reload.py`, `__main__.py`, `Dockerfile`
(comment: `/tmp` now holds the record copy during verification), `tests/test_service_name_lock.py` (new),
`tests/test_config_v1.py`, `README.md`, `docs/operator/CONFIG-REFERENCE.md`, `sidecar/CHANGELOG.md`.
No keys, hostnames or IPs are committed. Tests use `*.boxcar.test`, `192.0.2.0/24`, `2001:db8::/32` and per-run keys.


---

📡 free trading signals — daily picks → [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
