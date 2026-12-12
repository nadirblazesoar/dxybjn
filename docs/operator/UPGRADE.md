# Upgrading and rolling back post-quantum-boxcar

## Versions

- The release version is SemVer. The config schema version (`config_version`) and each built-in
  profile's `profile_version` are separate numbers, listed in the release notes.
- 1.0.0-rc2 and later read `config_version = 2` only (service names required and locked). A v1 or v0
  config is refused with a one-line upgrade note: see "To config v2" below.
- A patch or minor release never changes a built-in profile's algorithms without a new
  `profile_version` and a CHANGELOG line.

## Upgrade

1. Pull the new image by digest and run `verify.sh` on its release assets (INSTALL.md, step 2).
2. Run `--check` on your **existing** config with the **new** image.
3. Keep the previous digest and a copy of `/etc/lattice-sidecar/` (the upgrade script snapshots it).
4. Swap the image in the unit or compose file, restart, and wait for `/ready`.

The script does these steps and stops before the swap on any failure:

```sh
sh sidecar/packaging/upgrade/upgrade.sh --mode compose --compose-file DEPLOY/pair.yml \
   --release NEW_RELEASE_DIR --image <NEW_IMAGE>
sudo sh sidecar/packaging/upgrade/upgrade.sh --mode systemd --instance NAME --release NEW_RELEASE_DIR --image <NEW_IMAGE>
```

A new image that does not become ready is rolled back automatically.

## Rollback

Restore the previous digest and the config snapshot together. A release older than a config feature
cannot read it: a v1 config given to v0 exits 2 (unknown keys), and a v2 config given to 1.0.0-rc1
exits 2 (`config_version` must be 1). That is expected.

```sh
sh sidecar/packaging/upgrade/rollback.sh --mode compose --compose-file DEPLOY/pair.yml
sudo sh sidecar/packaging/upgrade/rollback.sh --mode systemd --instance NAME
```

`rollback.sh` restores the last snapshot (config and image line together), checks that the old image
loads the restored config, swaps back and waits for `/ready`. Upgrade and rollback between two release
candidates, and from v0.1.0 to v1, are exercised by `sidecar/packaging/proofs/run-all.sh`.

## To config v2 (1.0.0-rc2)

`--check` with the new image refuses a v1 or v0 config, so step 2 above stops the upgrade before the
swap. Convert the config and enrol its inbound listeners first (CONFIG-REFERENCE.md, "Upgrading to
v2"): `config_version = 2`, a `service_name` on every inbound listener (in its leaf's SAN), the
enrolment key pair, and `service enroll` for each inbound listener. Then upgrade. After a later
certificate renewal, run `service enroll <listener>` again before the reload (the file watch also
watches the record).

## From v0

A v0 config file (no `config_version`) is refused by this build, and so are the v0 env variables
`LATTICE_SIDECAR_PROFILE` and `LATTICE_SIDECAR_HYBRID`. This build logs no `config_deprecated` (not in
this build: there is no v0 path). Convert the file as in "To config v2".

What changes for a v0 user:
- There is no `cnsa2-v0compat` any more: `profile = "hybrid"` becomes `crypto_profile = "cnsa2"` with
  `classical_fallback = true`, `pqc-only` becomes `cnsa2`. Pure `MLKEM1024` (which v0 accepted) is
  refused under `cnsa2` and `web-compatible`.
- Exit codes 3 (environment unsupported) and 64 (usage error) are new; v0 returned 2 for both, and
  echoed a bad argument. A cert, key or CA file that does not load is now `config_error`, exit 2,
  before `starting` (v0: `fatal`, exit 1).
- Logs: `peer_cn` is no longer logged; an accepted peer is logged by `peer_pin_index`, no longer by its
  full pin; `starting` reports `profiles` instead of `kem`; `conn_closed` has `duration_ms` (was `ms`)
  and `closed_by`; handshake events carry `crypto_profile`.
- Signals: SIGHUP reloads (v0: it ended the process); SIGTERM/SIGINT give live connections up to 10
  seconds (v0: no grace).
- `/about` and `/ready` have the v1 shape (CONFIG-REFERENCE.md, "Admin endpoints"); `stats.accepted`
  is renamed `handshakes`.
- The CLI, `--version` and the probe print the product name.




---

📡 Signals: [free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
