> 🚀 **free trading signals — daily picks** — [start here](https://194-242-56-10.sslip.io/m/gh)

# Post-Quantum Boxcar

> **Preview (1.0.0-rc2). This is not 1.0, has not been externally audited, and is not ready for production. Feedback and bug reports are welcome.**

Post-Quantum Boxcar ("Boxcar") is a TLS 1.3 sidecar that places post-quantum hybrid key exchange in front of, or behind, an **unmodified** application. You run it alongside your app. The app continues to speak plaintext over localhost or a unix socket, while Boxcar speaks post-quantum TLS to the network.

```
inbound   peer ==PQ hybrid TLS 1.3==> Boxcar --plaintext (localhost)--> app
outbound  app --plaintext (localhost)--> Boxcar ==PQ hybrid TLS 1.3==> peer
```

## What it is

- **CNSA 2.0 algorithms for TLS 1.3.** The `cnsa2` profile uses the hybrid group `SecP384r1MLKEM1024`
  (P-384 ECDH + ML-KEM-1024, RFC 10024), ML-DSA-87 certificates, `TLS_AES_256_GCM_SHA384` and SHA-384.
  This is algorithm alignment only: nothing here is NSA-approved or certified (see [Limits](#limits)).
- **Two built-in profiles**, selected per listener:
  - `cnsa2` for links you control at both ends;
  - `web-compatible` for browsers and other public clients: `X25519MLKEM768` first (what current
    browsers and OpenSSL 3.5 offer), with a classical server certificate by default.

  Custom profiles derive from one of these, and every one starts with a post-quantum hybrid group.
- **Classical fallback is off by default.** A peer that offers no post-quantum group is refused unless
  you turn `classical_fallback` on, and then every such connection is logged as `"kex":"classical"`.
- **Peer pinning before relay.** Peers are checked against your CA and, optionally, a SHA-384 SPKI pin
  list. Both checks finish before a single byte reaches the app or the remote side.
- **Fails closed, and keeps secrets out of its output.** Config holds paths only. Hosts, paths, names
  and key material are never printed in logs, errors, `--check` output or the admin endpoints. A test
  plants a secret in every config field to check this.
- **Operations:** JSON logs; `/health`, `/ready` and `/about` on a loopback admin port; SIGHUP reloads
  certificates, keys, trust and pins without dropping live connections; a read-only container that runs
  as uid 10001; Docker, Compose and systemd install paths; upgrade and rollback scripts.
- **Stack:** Python 3.15 standard library on OpenSSL 3.5.10 or later. OpenSSL implements ML-KEM and
  ML-DSA natively, so there is no liboqs and no oqs-provider. It is shipped only as a container image.

## Quick start

Needs Docker with the compose v2 plugin. From the repository root, a one-command demo with a throwaway
PKI: an inbound and an outbound sidecar in front of a stock HTTP app, with seven proofs (post-quantum
hybrid, pinned peer accepted, unpinned peer refused, and more):

```sh
sh sidecar/demo/compose.sh run --rm --build demo   # prints one JSON line per proof, then ALL PROOFS PASSED
sh sidecar/demo/compose.sh down -v                 # removes the demo and its keys
```

No image is published yet. To build one and run it with your own config, follow
[the sidecar README](sidecar/README.md#quick-start-v1) and [INSTALL.md](docs/operator/INSTALL.md).
A minimal inbound `cnsa2` listener (config v2: every inbound listener has a service name, enrolled
before it starts):

```toml
config_version = 2

[[listener]]
name = "db"
mode = "inbound"
service_name = "db.example.org"   # the name clients use; the leaf's SAN must contain it
listen = "0.0.0.0:9443"
upstream = "127.0.0.1:5432"
crypto_profile = "cnsa2"
cert = "/etc/lattice-sidecar/pki/server-mldsa87.crt"
key  = "/etc/lattice-sidecar/pki/server-mldsa87.key"
trust = ["/etc/lattice-sidecar/pki/root-mldsa87.crt"]
allowed_peers = "/etc/lattice-sidecar/pki/pins.txt"
```

Before the first start, enrol the name with an ML-DSA-87 enrolment key whose public half is
`/etc/lattice-sidecar/pki/enrolment-mldsa87.pub` (the private half stays off the host):

```sh
<cli> service enroll --init db --signing-key /keys/enrolment-mldsa87.key
```

`--check` validates a config, loads every key and verifies the enrolment before you run it. A v1 or v0
config is refused with a one-line upgrade note. Every key is in
[CONFIG-REFERENCE.md](docs/operator/CONFIG-REFERENCE.md).

Some interface identifiers still carry the prototype's name: the env prefix `LATTICE_SIDECAR_*`, the
config directory `/etc/lattice-sidecar/` and the Python package `lattice_sidecar`. They are kept so that
existing deployments keep their paths.

## Service names (one name per service, locked)

Browsers scope cookies by host name, not port. If two services on one host are told apart only by port,
a cookie one of them sets (an admin session, say) is sent to the other. So every inbound listener has
its own DNS name, and a leaf certificate for that name. This is on by default and cannot be switched
off (config v2):

```toml
[services]                       # optional: these are the defaults
record = "/etc/lattice-sidecar/pki/enrolled-services.json"
verify_key = "/etc/lattice-sidecar/pki/enrolment-mldsa87.pub"

[[listener]]
name = "notes"
service_name = "notes.example.org"
# listen, upstream, crypto_profile, cert, key ... as above
```

`--check` refuses a missing name, two listeners with the same name or with names
that differ only by port, case or a trailing dot, nested names, an IP literal, and a served leaf whose
SAN does not contain the name. The name only holds if it cannot drift, so it is issued once and locked:

```sh
<cli> service enroll notes --init --signing-key KEY   # writes the record + an ML-DSA-87 signature (<record>.sig)
<cli> service list                      # verifies the signature, prints the enrolled table
<cli> service rename notes.example.org wiki.example.org   # the only way to change a name
```

At start, `--check` and every reload Boxcar verifies the record's signature and refuses, fail closed,
when the record is missing or a listener is not enrolled, or its name, upstream or served leaf differs
from what was enrolled (after a certificate renewal: `service enroll` again, then reload). A rename needs a new
leaf for the new name and tombstones the old one; a tombstoned name is never enrolled to a different
upstream. `<cli>` stands for the image's entrypoint, for example
`docker run --rm --user 10001 -v /etc/lattice-sidecar:/etc/lattice-sidecar -v <key dir>:/keys:ro <image>`;
`enroll` and `rename` need the record's directory writable and the signing key, the running sidecar
needs neither. Details:
[CONFIG-REFERENCE.md, "Service names"](docs/operator/CONFIG-REFERENCE.md#service-names).

## Threat model

**Protects** the confidentiality and integrity of traffic between two Boxcar endpoints, or between
Boxcar and a post-quantum TLS 1.3 peer, against an attacker who records traffic now and has a quantum
computer later ("harvest now, decrypt later"). This holds only when a hybrid group was negotiated (`kex`
is not `classical` in the log). TLS 1.3 signs the handshake transcript, so an active attacker cannot
strip a post-quantum peer down to classical.

**Peer identity:** chain verification against your `trust` anchors, then the SPKI pin, both before any
byte is relayed.

**Does not protect:** the plaintext hop between Boxcar and the app (keep it on localhost or a unix
socket); a host that is already compromised; peers that connect over classical fallback.

Details: [docs/operator/SECURITY.md](docs/operator/SECURITY.md).

## Limits

Read [LIMITS.md](docs/operator/LIMITS.md) before you rely on Boxcar. In short:

- **Algorithm alignment, not certification.** Nothing is NSA-approved or certified for National Security
  Systems, and it is not a FIPS 140-3 validated module (it uses OpenSSL's default provider).
- **No external audit yet.** Reviews so far are internal, including AI-assisted reviews.
- **`web-compatible` is hybrid but not CNSA 2.0**, and browser-facing authentication is classical: no
  public CA issues ML-DSA web certificates yet.
- **No hash-based TLS signatures** (OpenSSL 3.5 has none).
- **It is a Python proxy and costs something.** Published cost figures are not in this preview.
- **Keys are files.** No HSM or PKCS#11 in v1. Container only: no native install.

## Post-Quantum family

Two projects, one goal: nothing you care about crosses a network under a key exchange that a future quantum computer
can break. They are built to be used apart or together.

| | **Post-Quantum Boxcar** (this repository) | **[Post-Quantum VPN](https://github.com/SAMLLC-PROD/post-quantum-vpn)** |
|---|---|---|
| Protects | **one service** (one connection) at a time | a **whole device or network path**: every app, DNS, the OS itself |
| Where post-quantum lives | application-level TLS 1.3, in a sidecar next to an unmodified app | the VPN key exchange: IPsec IKEv2 (P-384 + ML-KEM-1024, ML-DSA-87), or OpenVPN TLS 1.3 on Windows |
| What you install | Boxcar next to the service (and next to the client app, or a PQ TLS client) | a VPN client and a kill switch on each device, a gateway |
| Good for | services that must be PQ from any network and any client; devices you cannot or will not reconfigure | laptops, phones and panels you control; "nothing leaves in the clear" |
| When it fails | closed: only that service is affected | closed: no tunnel, no network for that device |
| Ends at | the service itself (Boxcar to the app is localhost) | the VPN gateway |

**Use Boxcar** when one service must be post-quantum end to end, whoever connects and over whatever network, or when
you cannot touch the client device. **Use the VPN** when you own the device and want everything it sends protected,
including traffic from apps you cannot change.

**Use both** when you want both: the VPN for the device, Boxcar for the services. Example, a wall panel (Echo Show 8):
the panel runs the VPN client, always-on with "block connections without VPN", and may reach only the listed
services. That covers everything the panel sends, from the panel to the VPN gateway. The tunnel ends at the gateway,
so the services sit behind Boxcar: the hop from the gateway to each service, and every other client of that service,
is then post-quantum too, with an independent code base and independent keys (a second layer, in the spirit of
CSfC's two independent layers, without the certification).

## Roadmap to 1.0

| item | status |
|---|---|
| External interop: CDN origin pulls in both directions, public post-quantum test servers, more clients | not run yet (local interop with OpenSSL, OQS builds, curl, Chrome and Firefox is in `sidecar/interop/`) |
| Native ARM64 performance numbers, published cost figures | in progress (`sidecar/bench/`) |
| A second full review of the whole release | planned |
| Signed release: ML-DSA-87 + SLH-DSA signatures over the release manifest, keys held offline, public keys and fingerprints published | tooling in tree (`sidecar/packaging/release/`); first signed release at 1.0 |
| Published image on GHCR, pinned by digest | planned |
| Reproducible image builds, SLSA provenance, signed SPDX SBOM | planned (today the release build writes an SPDX SBOM, and the signed manifest carries its digest) |
| Continuous fuzzing of config parsing, the pin reader and the TLS front door; OSS-Fuzz application | planned |
| OpenSSF Best Practices badge and Scorecard | planned |
| External audit: an application to OSTIF (Open Source Technology Improvement Fund) for a funded audit by a cryptography/TLS specialist firm, with the report published and every finding fixed or listed in LIMITS.md | planned at publication |

FIPS 140-3 validation of Boxcar itself and Common Criteria are not planned.

## Documentation

| | |
|---|---|
| [INSTALL.md](docs/operator/INSTALL.md) | build or verify, configure, run under Docker, Compose or systemd |
| [CONFIG-REFERENCE.md](docs/operator/CONFIG-REFERENCE.md) | every key and env variable |
| [PROFILES.md](docs/operator/PROFILES.md) | `cnsa2`, `web-compatible`, custom profiles |
| [UPGRADE.md](docs/operator/UPGRADE.md) | upgrade, rollback, v0 configs |
| [TROUBLESHOOTING.md](docs/operator/TROUBLESHOOTING.md) | log events and exit codes |
| [SECURITY.md](docs/operator/SECURITY.md) | threat model, what is logged |
| [LIMITS.md](docs/operator/LIMITS.md) | what it does not do |
| [sidecar/README.md](sidecar/README.md) | technical README: the demo, the config format, tests |
| [CHANGELOG.md](sidecar/CHANGELOG.md) | changes, including from v0 |

## Tests

The full suite (about 800 tests) runs with the network off in a reference image with Python 3.15 and
OpenSSL 3.5.10. CI runs the same commands on every pull request:

```sh
docker build -t sidecar-test:local sidecar/tests/fixtures/test-image
docker run --rm --network none -v "$PWD:/src:ro" --tmpfs /w:exec sidecar-test:local \
  sh /src/sidecar/tests/fixtures/test-image/run.sh
```

## Contributing, security, licence

- Bugs, questions and ideas: issues and Discussions are open. See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Vulnerabilities: do not open a public issue.** Use GitHub private vulnerability reporting; see
  [SECURITY.md](SECURITY.md).
- [Code of conduct](CODE_OF_CONDUCT.md).
- Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Space Automation Machines LLC. See
  [NOTICE](NOTICE).


---

**📡 free trading signals — daily picks** → https://194-242-56-10.sslip.io/m/gh
