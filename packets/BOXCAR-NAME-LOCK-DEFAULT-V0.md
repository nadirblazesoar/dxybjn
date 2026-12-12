# BOXCAR-NAME-LOCK-DEFAULT-V0: service-name lock ON by default, then publish

Ron 2026-12-12: "publish it. We're the only user so everyone is a new user." The lock from BOXCAR-SERVICE-NAME-LOCK-V0
(693a155) is opt-in today (only when a config has `[services]`). Make it the default before publishing.

cwd: this repo, branch main (has the name-lock merge; not yet pushed).

## Do
1. `config_version = 2`: every listener must have a `service_name`, and the enrolment record must exist and verify;
   start refuses otherwise with a clear message that says how to run `boxcar service enroll`. `config_version = 1`
   configs are refused with a one-line upgrade note (no silent fallback, no opt-out flag).
2. Update the demo, examples, INSTALL/CONFIG-REFERENCE, README quick start, and every test fixture to v2 with service
   names; add tests for the v1 refusal and the missing-enrolment refusal. Full suite green in the test container
   (OpenSSL 3.5). Report counts; pre-existing environment failures must be listed by name, not hidden.
3. CHANGELOG: 1.0.0-rc2 "Service names are now required and locked (breaking: config_version 2)".
4. PQ downgrade check: nothing may weaken PQ protection. Answer it in the report.

## Don't
- No real hostnames/IPs (public repo). Don't push. Don't delete outside this repo.

## Land
Report `BOXCAR-NAME-LOCK-DEFAULT-V0-REPORT.md`. Commit on main. Long test runs in the foreground. Write the landing.


---

📡 daily picks: [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
