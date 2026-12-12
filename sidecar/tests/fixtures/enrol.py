# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Enrolment for test configs (config v2, BOXCAR-NAME-LOCK-DEFAULT-V0).

Every inbound listener of a v2 config has a service_name and must be enrolled
in an ML-DSA-87-signed record before it starts. Tests that are not about the
lock get that done here:

    text = enrolled(config_text, workdir)   # adds [services], enrols every inbound listener

`enrolled` appends a [services] table (a per-config record in WORKDIR, the
session's enrolment key pair) unless the text has one, then runs
`services.enroll` in-process for every inbound listener. A config the test
expects to be refused (load or enrolment fails) is returned with the table and
no record: the sidecar then refuses it for the reason the test is about, or,
if that reason is the lock itself, for the missing record.

The key pair is generated per run (OpenSSL >= 3.5 CLI) into a temp dir.
"""
from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .pki import openssl_cli

_KEYS: tuple[Path, Path] | None = None


def keys() -> tuple[Path, Path]:
    """(signing key, verify key) of this run's ML-DSA-87 enrolment key pair."""
    global _KEYS
    if _KEYS is None:
        exe = openssl_cli()
        if not exe:
            raise RuntimeError("no OpenSSL >= 3.5 CLI (set LATTICE_TEST_OPENSSL)")
        d = Path(tempfile.mkdtemp(prefix="lse-"))
        atexit.register(shutil.rmtree, d, True)
        priv, pub = d / "enrolment-mldsa87.key", d / "enrolment-mldsa87.pub"
        subprocess.run([exe, "genpkey", "-algorithm", "ML-DSA-87", "-out", str(priv)], check=True,
                       capture_output=True)
        subprocess.run([exe, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
        _KEYS = (priv, pub)
    return _KEYS


def services_table(record: Path) -> str:
    priv, pub = keys()
    return (f"\n[services]\nrecord = {json.dumps(str(record))}\nverify_key = {json.dumps(str(pub))}\n"
            f"signing_key = {json.dumps(str(priv))}\n")


def services_inline(record: Path) -> str:
    """The same table as ONE top-level line (`services = {...}`), for a test
    that pins line numbers or appends keys to the last table."""
    priv, pub = keys()
    return (f"services = {{ record = {json.dumps(str(record))}, verify_key = {json.dumps(str(pub))}, "
            f"signing_key = {json.dumps(str(priv))} }}\n")


def with_services(text: str, record: Path) -> str:
    """TEXT with a [services] table for RECORD appended (unless it has one)."""
    return text if "[services]" in text or "\nservices = {" in text else text.rstrip("\n") + "\n" + services_table(record)


def enrol(config_path: Path, env: dict | None = None) -> bool:
    """(Re-)enrol every inbound listener of CONFIG_PATH: what an operator runs
    after a certificate change. True when every one was enrolled."""
    from lattice_sidecar import config, services
    env = {k: v for k, v in (os.environ if env is None else env).items()}
    if openssl_cli():
        os.environ.setdefault("LATTICE_SIDECAR_OPENSSL", openssl_cli())
    try:
        cfg = config.load(str(config_path), env=env)
    except Exception:  # noqa: BLE001 - the test is about a refusal; the sidecar reports it
        return False
    ok = True
    for lst in cfg.listeners:
        if lst.mode != "inbound":
            continue
        try:  # each listener on its own: one with a missing cert must not leave the others unenrolled
            services.enroll(cfg, lst.name, init=not Path(cfg.services.record).exists())
        except Exception:  # noqa: BLE001 - as above
            ok = False
    return ok


def enrol_in_subprocess(config_path: Path, env: dict) -> bool:
    """enrol() in a child process with ENV as its whole environment, so ${VAR}s
    expand exactly as the sidecar started with ENV expands them (and threads
    never touch os.environ). The real OpenSSL CLI is used even when ENV plants
    something else in LATTICE_SIDECAR_OPENSSL."""
    here = Path(__file__).resolve().parents[1]
    env = dict(env)
    for k in ("LATTICE_SIDECAR_OPENSSL", "LATTICE_TEST_OPENSSL"):
        if os.environ.get(k):
            env[k] = os.environ[k]
        else:
            env.pop(k, None)
    code = ("import sys; sys.path[:0] = [sys.argv[2], sys.argv[3]]; from fixtures.enrol import enrol; "
            "sys.exit(0 if enrol(sys.argv[1]) else 1)")
    # cwd = the config's dir: a relative record path (the gate plants one) lands there, never in the tree
    r = subprocess.run([sys.executable, "-c", code, str(config_path), str(here), str(here.parent)], env=env,
                       cwd=Path(config_path).parent, capture_output=True, timeout=60)
    return r.returncode == 0


def enrolled(text: str, workdir: Path, env: dict | None = None, name: str | None = None) -> str:
    """TEXT with [services] added and every inbound listener enrolled (see module doc)."""
    workdir = Path(workdir)
    tag = name or f"{os.getpid()}-{next(_SEQ)}"
    out = with_services(text, workdir / f"enrolled-{tag}.json")
    p = workdir / f"enrol-{tag}.toml"
    p.write_text(out)
    try:
        enrol(p, env)
    finally:
        p.unlink(missing_ok=True)
    return out


def _seq():
    n = 0
    while True:
        n += 1
        yield n


_SEQ = _seq()
