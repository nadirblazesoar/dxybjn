# BOXCAR-NAME-LOCK-DEFAULT-V0: report

Builder job `boxcar-name-lock-default-v0`, 2026-12-12. Committed on `builder/boxcar-name-lock-default-v0`
(the packet says "commit on main"; the job said to commit on the builder branch). **Not pushed, not
published.** The packet title says "then publish"; publishing is outside this job (no push).

## What was built

| packet item | where | state |
|---|---|---|
| 1. `config_version = 2`: names required, record must exist and verify, refusal says how to enrol; v1 refused with a one-line upgrade note, no fallback, no opt-out | `config.py` (`_file_version`, `_listener`, `_services`, `load`, `UPGRADE_NOTE`, `ENROLL_HINT`), `services.py` (`check`, `read_record`) | done; see decisions 1 to 4 |
| 2. demo, examples, INSTALL / CONFIG-REFERENCE, README quick start, every test fixture to v2; tests for the v1 and missing-enrolment refusals; full suite | `demo/*`, `packaging/examples/*`, `docs/operator/*`, `README.md`, `sidecar/README.md`, `tests/**` | done, except that the Docker demo and proofs were not run (no Docker on this host); see "Not done" |
| 3. CHANGELOG 1.0.0-rc2 | `sidecar/CHANGELOG.md`; `__version__` is now `1.0.0-rc2` | done |
| 4. PQ downgrade check | below | answered: no weakening |

How it behaves now:
- **v2 only.** A v1 file is refused, exit 2, with one `config_error` line:
  `config.config_version (line 1): is 1: this build reads config_version = 2 only: set it, give every
  inbound listener a service_name and enrol them (`post-quantum-boxcar service enroll --init <listener name>`);
  see CONFIG-REFERENCE.md, "Upgrading to v2"`. A v0 file (no `config_version`) gets the same note. So do
  the v0 env variables `LATTICE_SIDECAR_PROFILE` / `_HYBRID` and the v0 keys `profile` / `hybrid` in a
  v2 file. A file-less env listener is v2.
- **Every inbound listener needs `service_name`.** Without it the config is refused, and the message
  tells you to set it and how to run `service enroll`.
- **The lock has no off switch.** `[services]` is optional and only moves the files. The defaults are
  `/etc/lattice-sidecar/pki/enrolled-services.json` (+ `.sig`) and `/etc/lattice-sidecar/pki/enrolment-mldsa87.pub`.
  `--check`, start and every reload refuse when the record is missing, the signature does not verify, or
  a listener is not enrolled or differs from its entry. The missing-record message is
  `services.record: missing (refusing: every inbound listener is enrolled before it serves): run
  `post-quantum-boxcar service enroll --init <listener name>` for the first inbound listener, then
  `service enroll <listener name>` for each other one (signs with services.signing_key)`. A `Config` built
  in code with `services=None` is held to the default paths too.
- **New:** `service enroll|rename --signing-key PATH`, so the private key need not be named in the
  config on the host.

## Decisions for Ron

1. **"Every listener" is implemented as every inbound listener.** An outbound listener serves no
   certificate and no browser reaches it by name, so there is nothing to lock. A `service_name` on an
   outbound listener stays a config error, as in BOXCAR-SERVICE-NAME-LOCK-V0, and a config with only
   outbound listeners reads no record. Requiring names on outbound listeners as well would be one
   condition in `config._listener`; there is nothing they would be checked against.
2. **v0 files are refused too**, not only v1. The packet names v1, but reading v0 through the old
   v0-compat path would be the silent fallback the packet rules out: deleting one `config_version`
   line would turn the lock off. The rc1 v0-compat path is therefore unreachable. The
   `cnsa2-v0compat` table entry and the v0 branch of `config._listener` are still in the code but
   unreachable from any config. Removing them is a follow-up; PROFILES.md says so.
3. **The default record path moved into the pki directory**
   (`/etc/lattice-sidecar/pki/enrolled-services.json`). It was `/etc/lattice-sidecar/enrolled-services.json`.
   The compose files and the systemd unit already mount that directory read-only, so the running
   sidecar can read the record and cannot change it, with no new mount. `enroll` needs the directory
   writable for that one command. Under systemd, point `[services]` at
   `${CREDENTIALS_DIRECTORY}/pki_enrolled-services.json`; there is a test for that.
4. **The lock check now runs after the TLS contexts are built.** It used to run before. It still runs
   before the generation exists, so nothing listens and nothing is swapped. This way a bad cert or key
   is reported as that, not as "not enrolled". The previous order made every cert error look like an
   enrolment error once enrolment became mandatory.
5. **Certificate renewal with `watch_files` on.** The record and its `.sig` are now watched files.
   After a renewal the watch first refuses the new leaf (not enrolled), then reloads again once
   `service enroll` has run. Renewal hooks (certbot and the like) must run `service enroll <listener>`.
   This is the main operational cost of the default. Enrol writes the record and the signature in two
   renames, so a watch poll can land between them: that gives one extra `reload_failed`, then a good
   reload on the next poll.
6. **Changing only a listener's `name` key** (a label) used to strand its entry, because the record is
   keyed by listener name, and nothing could fix that except deleting the record. Re-enrolling under the
   new label now moves the entry. This only works when the service name **and** the upstream are
   unchanged; anything else still needs `rename`.
7. **Retired v0 tests are kept, not deleted.** They use the repo's own mechanism:
   `@pytest.mark.v0_behaviour("V2", ...)`, with `"V2"` added to `conftest.DELIVERED`, so they are strict
   expected failures. `test_profiles_v0compat.py` now carries the rc1 v0 demo configs inline, so it
   fails for the right reason: v0 is refused.
8. **Version bumped to `1.0.0-rc2`** (`__init__.py`, README / SECURITY / CONTRIBUTING preview lines), to
   match the CHANGELOG entry.

## Not done / needs a decision

- **Docker: nothing was run.** This host has no Docker, so none of these ran: the demo
  (`compose.sh run demo`), `verify-tcp.sh` and the packaging proofs. Checked by hand instead, with the
  OpenSSL 3.5.4 CLI and Python 3.15:
  - the demo's `gen-demo-pki.sh` + `sidecar.toml` + `client-sidecar.toml` (paths rewritten): `--check`
    refuses with the missing-record message, both `service enroll` commands succeed, then `--check`
    passes for both sidecars;
  - `packaging/examples/inbound.toml` + `outbound.toml` with `gen-test-pki.sh`: enrol, then `--check`
    passes.
  The new compose `enrol` one-shot (and certgen's `chmod 770 /pki`) is untested.
- **Packaging proofs.** `lib.sh` gained `enrol_all`, which `config_for` calls, for the install proofs
  (untested). The **upgrade and rollback proofs** (`upgrade-compose.sh`, `systemd-proof.sh` steps
  rc1 -> rc2 -> rc1 "same config") and `v0-v1.sh` assume one config that both images read. A breaking
  schema rules that out: rc1 refuses v2 and rc2 refuses v1. They need a redesign (convert-and-enrol
  between the images, or a test that the refusal happens before the swap). Your call; not changed.
- **`bench/` and `legacy/` harnesses** still use v0/v1 configs (`bench/configs/toml/*`,
  `legacy/conf/v0|v1`). This build refuses them. Not converted: they are Docker harnesses, not test
  fixtures, and I could not run them.
- `events.py` still registers `config_deprecated`; nothing emits it. TROUBLESHOOTING.md lists it as
  "Not emitted".

## Tests

Environment: no reference test container on this host (no Docker). The suite ran in the same
environment as the BOXCAR-SERVICE-NAME-LOCK-V0 report: Python 3.15.2 with OpenSSL 3.5.10 (the `ssl`
module) and an OpenSSL 3.5.4 CLI (`LATTICE_TEST_OPENSSL`, `LATTICE_SIDECAR_OPENSSL`), full suite in the
foreground from `sidecar/`.

| run | passed | failed | skipped | xfailed | total |
|---|---|---|---|---|---|
| baseline (before any change) | 787 | 5 | 4 | 4 | 800 |
| final | **782** | **5** | 4 | **25** | 816 |

The 5 failures are the same tests in both runs. All are environmental, pre-existing and unrelated:
- `test_key_material.py::test_non_pem_secret_used_as_key_path_is_not_logged[--check-full-OSError: Filename too long]`
- `test_key_material.py::test_non_pem_secret_used_as_key_path_is_not_logged[startup-full-OSError: Filename too long]`
  (glibc says "File name too long"; the test expects musl's "Filename too long", as in the Alpine image)
- `test_lifecycle_failclosed.py::test_fc10_v1_trust_system_hostname_check` and
  `test_profiles_chain.py::test_trust_system_parses_the_image_bundle` (this Python build has no system CA bundle)
- `test_release_healthcheck.py::test_exit_code_follows_ready_and_prints_nothing[200-0]` (healthcheck process probe on this host)

Skips, the same 4 as the baseline: ICD.md not in the repo, no legacy-OpenSSL Python, loopback TCP
refused, no Alpine apk db.

xfailed: 4 pre-existing, plus 21 v0 behaviours retired by this change (strict, `v0_behaviour("V2")`):
- 13 in `test_config_v1.py`;
- `test_integration.py::test_pure_mlkem1024_client`;
- 2 restart-only cases in `test_lifecycle_reload.py` (the v0 keys `profile` and `hybrid`);
- `test_profiles_identity.py::test_v0_file_keeps_v0_slot_rules`;
- `test_release_healthcheck.py::test_v0_file_without_admin_stays_off`;
- the 3 tests of `test_profiles_v0compat.py`.

New or rewritten tests for this packet:

| behaviour | tests |
|---|---|
| v1 refused, one line, exit 2, at `--check` and at start | `test_service_name_lock.py::test_v1_config_refused_with_the_upgrade_note`, `test_config_v1.py::test_v1_rejects[... config_version = 1 ...]` (whole message pinned), `test_unit.py::test_config_rejects[...]` |
| v0 file / v0 env variables refused with the note | `test_config_v1.py::test_v0_file_is_refused_with_the_upgrade_note`, `::test_v0_env_variables_are_refused_with_the_upgrade_note`, `::test_env_version_rules` |
| missing enrolment refused, says how to enrol; real process exits 2, one line, nothing bound | `test_service_name_lock.py::test_start_refuses_missing_record`, `::test_start_refuses_unenrolled_listener` |
| missing `service_name` refused, says how to enrol | `test_config_v1.py::test_v1_rejects[...]`, `test_unit.py::test_env_only_listener`, `test_service_name_lock.py::test_lock_needs_a_name_on_every_inbound_listener` |
| no off switch: no table = default paths; a `Config` with `services=None` is still checked | `test_service_name_lock.py::test_the_lock_has_no_off_switch`, `::test_services_table_keys_default_and_cannot_be_emptied`, `test_unit.py::test_minimal_config` |
| outbound-only config needs no record | `test_service_name_lock.py::test_outbound_only_config_needs_no_record` |
| `--signing-key`, label move, record watched | `::test_signing_key_from_the_command_line`, `::test_relabelled_listener_keeps_its_entry`, `::test_file_watch_sees_the_record` |
| env-only is v2 | `test_config_v1.py::test_env_only_is_v2`, `test_release_healthcheck.py::test_file_less_env_listener_follows_its_schema` |
| systemd credential paths for `[services]` | `test_release_packaging.py::test_credentials_directory_expands_in_every_path_field` |

Fixtures: `tests/fixtures/enrol.py` is new. It appends a `[services]` table, signs with a per-run
ML-DSA-87 key and enrols every inbound listener. `SidecarProc(config_text=...)`, conftest's `Sidecar`
and `test_lifecycle_common.config()` use it; `reload_and_wait` re-enrols before each SIGHUP, as an
operator would after a rotation. Test leaves carry `svc0..svc15.boxcar.test` in their SAN. The demo PKI
carries `public.boxcar.test` and `partner.boxcar.test`.

The I-4 secret gates still pass, and still start real processes:
- `conformance/test_no_secrets.py` now enrols each case in a child process with that case's env, and
  plants into the `[services]` keys in place (it used to append a duplicate table, which is broken
  TOML). The env-listener cases run with a file that holds only `[services]` + `[admin]`.
- `test_no_echo.py` covers `service_name`, `crypto_profile` and `LATTICE_SIDECAR_SERVICE_NAME`, and
  runs the env cases both with that file and with no file.

One fix during the run: the gate's enrol child first ran with the repo as its working directory, so the
planted relative `services.record` path wrote 3 throwaway records (no keys) into `sidecar/`. They were
deleted, and the child now runs in the case's directory. The final run left the tree clean.

## PQ downgrade check

**Nothing here weakens PQ protection; two things get stronger.**
- Unchanged: `profiles/builtin.toml`, `profile.py`, `tlsctx.py`, every group, sigalg, cipher suite and
  TLS version. ML-KEM-768 is not made a default anywhere. No classical curve, no EdDSA, nothing below
  TLS 1.3.
- Stronger: the v0 path is gone, so `cnsa2-v0compat` can no longer be reached from a config. That
  profile had pure `MLKEM1024`, a flat group list in which a classical key share could win
  (`fallback_tier = false`), and no restriction on chain signatures. Every listener now runs
  `cnsa2`, `web-compatible` or a custom profile, which has the tiered fallback.
- Demo: v0 `hybrid` becomes `cnsa2` + `classical_fallback = true` (tiered), and `pqc-only` becomes
  `cnsa2`. The "pure PQC" proof is now "pure ML-KEM refused".
- The enrolment record stays ML-DSA-87 only, and any other `verify_key` type is still refused.
- Moving the lock check after the context build serves nothing before the check passes. On reload the
  previous generation keeps serving, as before.

## Files

Code: `lattice_sidecar/config.py`, `services.py`, `reload.py`, `__init__.py`; `packaging/image/healthcheck.py`
(admin default is now unconditional). Demo: `demo/sidecar.toml`, `client-sidecar.toml`,
`docker-compose.yml` (new `enrol` step and service-name aliases), `gen-demo-pki.sh`, `run-proofs.sh`,
`verify-tcp.sh`. Packaging: `packaging/examples/{inbound,outbound}.toml`, `gen-test-pki.sh`
(throwaway enrolment key pair), `packaging/proofs/lib.sh`. Docs: `README.md`, `sidecar/README.md`,
`CHANGELOG.md`, `docs/operator/{CONFIG-REFERENCE,INSTALL,UPGRADE,TROUBLESHOOTING,PROFILES,SECURITY}.md`,
`SECURITY.md`, `CONTRIBUTING.md`. Tests: every `config_version = 1` / v0 fixture under `tests/`, plus
`tests/fixtures/enrol.py`.

No keys, real hostnames or real IPs are committed. Names are `*.boxcar.test`, `*.example.org` and
`partner.example`; addresses are loopback and the existing documentation ranges; every key is generated
per run.


---

[📡 free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
