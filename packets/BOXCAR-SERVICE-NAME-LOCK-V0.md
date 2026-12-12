# BOXCAR-SERVICE-NAME-LOCK-V0: a service's name is issued at enrolment and locked

Why (Ron 2026-12-12): browsers scope cookies by host name, not port. Services on one host told apart only by port
share cookies (found in the dogfood and the Station test: Frigate's admin cookie went to notes and Jellyfin). A name
per service fixes it, but only if the name cannot drift: renaming or reusing a name brings the leak back. So the
name is issued once, at enrolment, and locked.

cwd: this repo, branch service-name-lock-v0. Product code is `sidecar/lattice_sidecar`.

## Do
1. Config: each listener gets `service_name` (a DNS name). Validation refuses: a missing name; two listeners with
   the same name; two listeners whose names share a cookie scope (same host name, differing only by port); a name
   that is an IP literal (cookies would be shared across every port on that IP).
2. Enrolment record: `boxcar service enroll <listener>` writes `enrolled-services.json` (name, upstream, listener
   port, leaf cert SHA-256, enrolled_at) signed with ML-DSA-87 (key path in config, never in output; verify with
   OpenSSL 3.5). At start Boxcar refuses (fail closed, clear log line) when a listener's name, upstream or served
   leaf differs from its enrolled entry, or the record's signature does not verify.
3. Served leaf: start refuses if the leaf's SAN does not contain the enrolled name.
4. `boxcar service rename <old> <new>`: the only way to change a name. Needs a new leaf for the new name, writes a
   new record version, and tombstones the old name (a tombstoned name can never be enrolled to a different
   upstream). `boxcar service list` shows the enrolled table.
5. Tests: each refusal above, rename + tombstone, signature tamper, secret-in-config scan still clean. Docs: README
   section + CHANGELOG entry.

## Don't
- No real keys, no home IPs/hostnames in the repo (public). Do not push. Do not delete outside this job's folder.
- PQ downgrade check: does any change weaken PQ protection (classical curve other than P-384/P-521, EdDSA,
  ML-KEM-768 default, TLS < 1.3, removing ML-DSA-87 or ML-KEM-1024)? Answer it in the report.

## Proof / land
`BOXCAR-SERVICE-NAME-LOCK-V0-REPORT.md` with the test list and results. Commit on the branch. Long test runs in the
foreground. Do not end the turn before committing and writing the landing.


---

📡 Signals: [free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
