# Installing post-quantum-boxcar

post-quantum-boxcar runs as a container image, under Docker, Podman, Docker Compose or systemd. There is
no native install (LIMITS.md item 13).

## 1. What you need

- Linux on x86-64 or ARM64. The full test suite has passed on x86-64, on ARM64 under QEMU emulation and
  natively on one ARM64 board (a Raspberry Pi 400). Broader native ARM64 testing is on the roadmap to 1.0.
- Docker with the compose v2 plugin. The install paths were tested with Docker 29. Podman is supported by
  the systemd drop-in `sidecar/packaging/systemd/podman.conf` but has not been tested yet.
- Key material for each listener: an ML-DSA-87 certificate and key for `cnsa2`, or a classical
  certificate for an inbound `web-compatible` listener (PROFILES.md). The image holds no keys.
- A DNS name for each inbound listener (its `service_name`), in its certificate's SAN, and an ML-DSA-87
  enrolment key pair that signs the record of those names (step 3).

## 2. Get and verify the release

Always verify before you run.

1. Download the release assets: `RELEASE-MANIFEST.json`, its two signatures
   (`.mldsa87.sig`, `.slhdsa.sig`) and `SHA384SUMS`.
2. Check the public-key fingerprints against the ones published with the release.
   **Preview:** no signed release exists yet. The release keys are generated and held offline by the
   maintainer and are published with the first signed release (`sidecar/packaging/release/keys/`).
3. Run `verify.sh`. It checks both signatures and every digest offline:
   `sh sidecar/packaging/release/verify.sh RELEASE_DIR --image <IMAGE> --expect-mldsa-fpr <fpr> --expect-slhdsa-fpr <fpr>`.
   The last line is `VERIFIED <name> <version>` with exit 0, or it ends in `FAILED` with exit 1. It needs
   OpenSSL 3.5 or later; see `sidecar/packaging/README-install.md`, section 0, for running it from an image.
4. Pull the image **by digest** from the manifest:
   `docker pull <REGISTRY>/post-quantum-boxcar@sha256:<index digest>`
   **Preview:** no image is published yet (GHCR is planned). Until then, build the image from source:
   `docker build -f sidecar/Dockerfile --target sidecar --build-arg PRODUCT_NAME=post-quantum-boxcar -t post-quantum-boxcar:dev .`

## 3. Write the config

Put the config at `/etc/lattice-sidecar/sidecar.toml` and key material under `/etc/lattice-sidecar/pki/`
on the host; both are mounted read-only. A minimal inbound `cnsa2` listener:

```toml
config_version = 2

[[listener]]
name = "db"
mode = "inbound"
service_name = "db.example.org"   # the name clients use; in the leaf's SAN; enrolled below
listen = "0.0.0.0:9443"
upstream = "127.0.0.1:5432"
crypto_profile = "cnsa2"
cert = "/etc/lattice-sidecar/pki/server-mldsa87.crt"
key  = "/etc/lattice-sidecar/pki/server-mldsa87.key"
trust = ["/etc/lattice-sidecar/pki/root-mldsa87.crt"]
allowed_peers = "/etc/lattice-sidecar/pki/pins.txt"
```

Then enrol the listener's service name (config v2: an inbound listener does not start until it is
enrolled). Make the enrolment key pair once, keep the private key off the host, and put the public key
next to the certificates:

```sh
openssl genpkey -algorithm ML-DSA-87 -out enrolment-mldsa87.key        # keep this off the host
openssl pkey -in enrolment-mldsa87.key -pubout -out /etc/lattice-sidecar/pki/enrolment-mldsa87.pub
docker run --rm --user 10001 -v /etc/lattice-sidecar/pki:/etc/lattice-sidecar/pki \
  -v /etc/lattice-sidecar/sidecar.toml:/etc/lattice-sidecar/sidecar.toml:ro -v "$PWD":/keys:ro \
  post-quantum-boxcar@sha256:<digest> service enroll --init db --signing-key /keys/enrolment-mldsa87.key
```

This writes `/etc/lattice-sidecar/pki/enrolled-services.json` and its `.sig` (the only command that
needs the pki directory writable). Enrol each other inbound listener the same way without `--init`, and
again after each certificate renewal. Details: CONFIG-REFERENCE.md, "Service names".

Every key is in CONFIG-REFERENCE.md.
Worked examples: `sidecar/packaging/examples/inbound.toml` and `outbound.toml`. To try things with a
throwaway PKI (never for production): `sidecar/packaging/examples/gen-test-pki.sh`.

## 4. Pre-flight

```sh
docker run --rm --read-only --user 10001 \
  -v /etc/lattice-sidecar:/etc/lattice-sidecar:ro \
  post-quantum-boxcar@sha256:<digest> --check
```

Exit 0 means the config was read, every certificate and key loaded, and every inbound listener's
service name is enrolled (signature verified). Exit 2 is a config error (including a missing or
non-matching enrolment), and
exit 3 means the environment is unsupported: OpenSSL or Python too old, or an algorithm the running
OpenSSL lacks (TROUBLESHOOTING.md, "Exit codes").

## 5. Run it

### Docker Compose

`sidecar/packaging/compose/` has `inbound.yml`, `outbound.yml` and `pair.yml` (both ends on one host, to
try a link end to end). Copy the file, the example config and `sidecar/packaging/examples/env.example`
(as `.env`, with `SIDECAR_IMAGE=<IMAGE>`) into a deploy directory, then:

```sh
docker compose -f pair.yml run --rm inbound --check
docker compose -f pair.yml up -d
```

The image's HEALTHCHECK asks `/ready` on the configured admin address, so `docker inspect` reports
`healthy` once every listener is bound.

### systemd

The unit `post-quantum-boxcar@.service` runs the signed image. Instance `%i` reads `/etc/lattice-sidecar/%i.toml`.
It runs `--check` before start and does not restart on exit codes 2, 3 or 64. `systemctl reload`
sends SIGHUP, which reloads the config (CONFIG-REFERENCE.md, "Reload"); a change to a restart-only
field needs `systemctl restart`.
Render and install the unit with `sidecar/packaging/systemd/render-unit.sh`. Key files are handed over
with `LoadCredential=`: in the instance config, name them `${CREDENTIALS_DIRECTORY}/pki_<file>`, and
point `[services]` at `${CREDENTIALS_DIRECTORY}/pki_enrolled-services.json` and
`${CREDENTIALS_DIRECTORY}/pki_enrolment-mldsa87.pub`. The full
steps are in `sidecar/packaging/README-install.md`, section (c).

## 6. Check you get a post-quantum connection

1. `curl -s 127.0.0.1:9901/ready` returns `{"ready":true,...}`.
2. Connect a client that offers the profile's group, for example
   `openssl s_client -groups SecP384r1MLKEM1024 -connect <host>:9443` (OpenSSL 3.5 or later).
3. The log shows `tls_accepted` with `"kex":"pqc-hybrid"` and `"group":"SecP384r1MLKEM1024"`.
   If it shows `"kex":"classical"`, the client offered no post-quantum group that this listener
   accepts. The usual cause is the client default: OpenSSL 3.5, Chrome and Firefox offer
   `X25519MLKEM768`, which `cnsa2` does not accept (it is ML-KEM-768; `web-compatible` accepts it), and
   so land on classical `secp384r1` against a `cnsa2` listener with classical fallback on (with fallback
   off the handshake fails). Give the client the profile's group (as in step 2,
   or `curl --curves SecP384r1MLKEM1024`). Only if it then still shows `classical` did the client offer
   no post-quantum group at all.


## Try it locally first

The repository has a one-command demo with a throwaway PKI. See [the sidecar README](../../sidecar/README.md), "One-command demo".


---

📡 daily picks: [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
