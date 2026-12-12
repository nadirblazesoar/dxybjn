"""The service-name lock (BOXCAR-SERVICE-NAME-LOCK-V0).

Browsers scope cookies by host name, not port: services on one host told apart
only by port share cookies. Each inbound listener therefore carries a
`service_name` (required since config v2; config.py validates it), and that
name is ISSUED at enrolment and LOCKED. The lock has no off switch
(BOXCAR-NAME-LOCK-DEFAULT-V0); [services] only moves the record and key:

  * `service enroll <listener>` writes the enrolment record (JSON, `record`)
    and a detached ML-DSA-87 signature over its exact bytes (`<record>.sig`),
    signed with `signing_key`. Any OpenSSL >= 3.5 checks it:
        openssl pkeyutl -verify -rawin -pubin -inkey <verify_key> \\
            -in <record> -sigfile <record>.sig
  * check() runs wherever a generation is built (--check, start, reload) and
    refuses, fail closed, when the record's signature does not verify, or a
    listener's name, upstream or served leaf differs from its enrolled entry,
    or a served leaf's SAN does not contain the name.
  * `service rename <old> <new>` is the only way to change a name: it needs a
    new leaf for the new name, writes a new record version and tombstones the
    old name. A tombstoned name is never enrolled to a different upstream.
  * `service list` prints the enrolled table.

Output rule (I-4): check() errors name listener[i] and fields, never a name,
address or path. `service list` prints the record's table: that is its job,
and it is a command the operator runs, not a log or endpoint.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import der
from . import product
from . import profile as prof
from .config import ENROLL_HINT, ConfigError, Listener, Services, cookie_scope_clash, load, service_name_norm
from .errors import os_reason, safe_reason

RECORD_FORMAT = 1
SIG_SUFFIX = ".sig"
SLOTS = (("pq", "cert"), ("classical", "classical_cert"))
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ENTRY_KEYS = ("listener", "service_name", "upstream", "listener_port", "leaf_sha256", "enrolled_at")
_TOMB_KEYS = ("service_name", "upstream", "tombstoned_at", "renamed_to")
_TOP_KEYS = ("record", "version", "written_at", "services", "tombstones")
_OPENSSL_TIMEOUT = 30


def _err(msg: str) -> ConfigError:
    return ConfigError(msg)


# ----------------------------------------------------------------- OpenSSL CLI

def openssl_exe() -> str:
    return os.environ.get("LATTICE_SIDECAR_OPENSSL") or "openssl"


def _openssl(*args: str) -> subprocess.CompletedProcess:
    """Run the OpenSSL CLI. Its stderr is never printed: it can name a path."""
    exe = openssl_exe()
    try:
        v = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=_OPENSSL_TIMEOUT)
        num = (v.stdout.split() + ["", ""])[1]
        have = tuple(int(x) for x in re.findall(r"\d+", num)[:2])
    except (OSError, subprocess.SubprocessError, ValueError):
        have = ()
    if len(have) < 2 or have < (3, 5):
        raise prof.ProfileError("services: an OpenSSL CLI >= 3.5 (ML-DSA-87) is needed to sign and verify the "
                                "enrolment record (LATTICE_SIDECAR_OPENSSL, default `openssl` on PATH)")
    try:
        return subprocess.run([exe, *args], capture_output=True, timeout=_OPENSSL_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        raise prof.ProfileError(f"services: the OpenSSL CLI did not run ({safe_reason(e)})") from None


def _pem_body(path: str, kind: str, where: str) -> bytes:
    """DER of the first `-----BEGIN <kind>-----` block of PATH."""
    try:
        text = Path(path).read_bytes().decode("ascii", "replace")
    except OSError as e:
        raise _err(f"{where}: cannot read ({os_reason(e)})") from None
    m = re.search(rf"-----BEGIN {kind}-----(.*?)-----END {kind}-----", text, re.S)
    if not m:
        raise _err(f"{where}: no {kind} PEM block")
    import base64
    try:
        return base64.b64decode("".join(m.group(1).split()), validate=True)
    except ValueError:
        raise _err(f"{where}: {kind} PEM block is not base64") from None


def verify_key_der(path: str) -> bytes:
    """The ML-DSA-87 public key (DER SPKI) at PATH; anything else is refused:
    a classical or smaller key would downgrade what guards the record."""
    spki = _pem_body(path, "PUBLIC KEY", "services.verify_key")
    try:
        alg = der.public_key_algorithm(spki)
    except (ValueError, IndexError):
        raise _err("services.verify_key: not a DER SubjectPublicKeyInfo") from None
    if alg != "ML-DSA-87":
        raise _err("services.verify_key: must be an ML-DSA-87 public key")
    return spki


def _signing_key_matches(signing_key: str, verify_key: str) -> None:
    want = verify_key_der(verify_key)
    r = _openssl("pkey", "-in", signing_key, "-pubout", "-outform", "DER", "-passin", "pass:")
    if r.returncode != 0:
        raise _err("services.signing_key: OpenSSL cannot read it as an unencrypted private key")
    if r.stdout != want:
        raise _err("services.signing_key: is not the private half of services.verify_key")


# ------------------------------------------------------------------ the record

def _check_shape(rec) -> dict:
    """Schema of a parsed record; ConfigError naming the bad element (no values)."""
    w = "services.record"
    if not isinstance(rec, dict) or sorted(rec) != sorted(_TOP_KEYS):
        raise _err(f"{w}: not an enrolment record (top-level keys)")
    if isinstance(rec["record"], bool) or rec["record"] != RECORD_FORMAT or isinstance(rec["version"], bool) or not isinstance(rec["version"], int) \
            or rec["version"] < 1 or not isinstance(rec["written_at"], str):
        raise _err(f"{w}: unsupported record format or version")
    if not isinstance(rec["services"], list) or not isinstance(rec["tombstones"], list):
        raise _err(f"{w}: services and tombstones must be arrays")
    for i, e in enumerate(rec["services"]):
        at = f"{w}: services[{i}]"
        if not isinstance(e, dict) or sorted(e) != sorted(_ENTRY_KEYS):
            raise _err(f"{at}: wrong keys")
        if not all(isinstance(e[k], str) and e[k] for k in ("listener", "service_name", "upstream", "enrolled_at")):
            raise _err(f"{at}: listener, service_name, upstream and enrolled_at must be strings")
        if e["listener_port"] is not None and (isinstance(e["listener_port"], bool)
                                               or not isinstance(e["listener_port"], int)):
            raise _err(f"{at}: listener_port must be an integer or null")
        lf = e["leaf_sha256"]
        if not isinstance(lf, dict) or not lf or not set(lf) <= {s for s, _ in SLOTS} \
                or not all(isinstance(v, str) and _HEX64.match(v) for v in lf.values()):
            raise _err(f"{at}: leaf_sha256 must map pq/classical to SHA-256 hex")
        try:
            if service_name_norm(e["service_name"], at + ".service_name") != e["service_name"]:
                raise _err(f"{at}.service_name: not in normalized form")
        except ConfigError:
            raise _err(f"{at}.service_name: not a valid service name") from None
    for i, t in enumerate(rec["tombstones"]):
        if not isinstance(t, dict) or sorted(t) != sorted(_TOMB_KEYS) \
                or not all(isinstance(t[k], str) for k in _TOMB_KEYS):
            raise _err(f"{w}: tombstones[{i}]: wrong keys or types")
    live = rec["services"]
    for i, a in enumerate(live):
        for j, b in enumerate(live[:i]):
            if a["listener"] == b["listener"]:
                raise _err(f"{w}: services[{i}] and services[{j}] enrol the same listener")
            if cookie_scope_clash(a["service_name"], b["service_name"]):
                raise _err(f"{w}: services[{i}] and services[{j}] share a cookie scope")
    return rec


def read_record(svc, missing_ok: bool = False) -> dict | None:
    """Verify the record's ML-DSA-87 signature, THEN parse it. Fail closed:
    any doubt is a ConfigError. None only when MISSING_OK and neither the
    record nor its signature exists (the first enrolment)."""
    rec_p, sig_p = Path(svc.record), Path(svc.record + SIG_SUFFIX)
    if missing_ok and not rec_p.exists() and not sig_p.exists():
        return None
    for p, what in ((rec_p, "services.record"), (sig_p, "services.record signature (<record>.sig)")):
        if not p.is_file():
            raise _err(f"{what}: missing (refusing: every inbound listener is enrolled before it serves): "
                       f"{ENROLL_HINT}")
    verify_key_der(svc.verify_key)  # the key type check runs before OpenSSL is asked
    try:
        body = rec_p.read_bytes()  # read ONCE: the bytes verified are the bytes parsed
    except OSError as e:
        raise _err(f"services.record: cannot read ({os_reason(e)})") from None
    # OpenSSL verifies a private copy (ML-DSA one-shot needs a file, not a pipe).
    try:
        with tempfile.NamedTemporaryFile(prefix="enrolled-") as copy:
            copy.write(body)
            copy.flush()
            r = _openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", svc.verify_key, "-in", copy.name,
                         "-sigfile", str(sig_p))
    except OSError as e:
        raise _err(f"services.record: cannot copy it to the temp directory to verify it ({os_reason(e)}; "
                   "the image needs its /tmp tmpfs)") from None
    if r.returncode != 0:
        raise _err("services.record: the ML-DSA-87 signature does not verify with services.verify_key "
                   "(refusing: the record was changed or not signed by the enrolment key)")
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _err("services.record: signed, but not UTF-8 JSON") from None
    return _check_shape(data)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def write_record(svc, rec: dict) -> None:
    """Sign REC with services.signing_key and replace the record + signature."""
    if not svc.signing_key:
        raise _err("services.signing_key: required by the `service` commands (it signs the record): set it in "
                   "[services] or pass --signing-key")
    _signing_key_matches(svc.signing_key, svc.verify_key)
    _check_shape(rec)
    body = (json.dumps(rec, indent=1, sort_keys=True) + "\n").encode()
    rec_p = Path(svc.record)
    tmp, tmp_sig = rec_p.with_name(rec_p.name + ".tmp"), rec_p.with_name(rec_p.name + SIG_SUFFIX + ".tmp")
    try:
        tmp.write_bytes(body)
        r = _openssl("pkeyutl", "-sign", "-rawin", "-inkey", svc.signing_key, "-in", str(tmp),
                     "-out", str(tmp_sig), "-passin", "pass:")
        if r.returncode != 0:
            raise _err("services.signing_key: OpenSSL could not sign the record with it")
        os.replace(tmp, rec_p)
        os.replace(tmp_sig, svc.record + SIG_SUFFIX)
    except OSError as e:
        raise _err(f"services.record: cannot write ({os_reason(e)})") from None
    finally:
        for p in (tmp, tmp_sig):
            p.unlink(missing_ok=True)


# ------------------------------------------------------------ served leaves

def served_leaves(lst: Listener) -> dict[str, str]:
    """slot -> certificate path, for every identity slot the listener serves
    (config refuses a slot a profile would not serve)."""
    return {slot: getattr(lst, f) for slot, f in SLOTS if getattr(lst, f, None)}


def _leaf_der(lst: Listener, field: str) -> bytes:
    where = lst.where(field)
    try:
        pem = Path(getattr(lst, field)).read_bytes().decode("ascii", "replace")
    except OSError as e:
        raise _err(f"{where}: cannot read the served leaf ({os_reason(e)})") from None
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    if not m:
        raise _err(f"{where}: no certificate")
    try:
        return ssl.PEM_cert_to_DER_cert(m.group(0))
    except ValueError:
        raise _err(f"{where}: not a PEM certificate") from None


def leaf_fingerprints(lst: Listener) -> dict[str, str]:
    """slot -> SHA-256 (hex) of the served leaf's DER."""
    return {slot: hashlib.sha256(_leaf_der(lst, f)).hexdigest() for slot, f in SLOTS if getattr(lst, f, None)}


def check_leaf_names(lst: Listener, also_refuse: str | None = None) -> None:
    """Every served leaf's SAN must contain the listener's service_name
    (exactly: a wildcard would cover sibling services). ALSO_REFUSE: a name
    the leaf must NOT carry (the old name, on rename)."""
    for slot, f in SLOTS:
        if not getattr(lst, f, None):
            continue
        try:
            names = der.san_dns_names(_leaf_der(lst, f))
        except (ValueError, IndexError):
            raise _err(f"{lst.where(f)}: cannot read the served leaf's subjectAltName") from None
        if lst.service_name not in names:
            raise _err(f"{lst.where(f)}: the served leaf's SAN does not contain the listener's service_name "
                       "(refusing: browsers would be served a certificate for another name)")
        if also_refuse and also_refuse in names:
            raise _err(f"{lst.where(f)}: the new leaf still names the old service name: a rename needs a leaf "
                       "for the new name only")


# ------------------------------------------------------------------ start check

def check(cfg) -> None:
    """Called by reload.build_generation (--check, start, every reload). Raises
    ConfigError (exit 2 / reload_failed) on the first refusal. Every inbound
    listener is held to the record; there is no way to switch this off (a
    Config without services, built in code, gets the default paths)."""
    inbound = [l for l in cfg.listeners if l.mode == "inbound"]
    if not inbound:
        return  # nothing serves browsers: no name to lock
    for lst in inbound:
        if not getattr(lst, "service_name", None):
            raise _err(f"{lst.where('service_name')}: required: every inbound listener has a service_name")
        check_leaf_names(lst)
    rec = read_record(getattr(cfg, "services", None) or Services())
    by_listener = {e["listener"]: e for e in rec["services"]}
    for lst in inbound:
        e = by_listener.get(lst.name)
        if e is None:
            raise _err(f"{lst.label}: not enrolled (refusing: {ENROLL_HINT})")
        if e["service_name"] != lst.service_name:
            raise _err(f"{lst.where('service_name')}: differs from the name enrolled for this listener "
                       "(refusing: a name changes only through `service rename`)")
        if e["upstream"] != str(lst.upstream):
            raise _err(f"{lst.where('upstream')}: differs from the upstream enrolled for this service name "
                       "(refusing: the name would reach another service)")
        if e["leaf_sha256"] != leaf_fingerprints(lst):
            raise _err(f"{lst.label}: the served leaf differs from the enrolled one (refusing: re-enrol after "
                       "a certificate change with `service enroll`)")
        for t in rec["tombstones"]:
            if t["service_name"] == lst.service_name and t["upstream"] != str(lst.upstream):
                raise _err(f"{lst.where('service_name')}: is tombstoned for another upstream (refusing)")


# --------------------------------------------------------------------- the CLI

class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # noqa: ARG002 - never echo an argument (I-4)
        raise _UsageError


def _parser() -> argparse.ArgumentParser:
    ap = _Parser(prog=f"{product.CLI_PROG} service", add_help=False,
                 description="Enrol, rename and list locked service names.",
                 epilog="exit codes: 0 ok, 2 config or record error, 3 no OpenSSL >= 3.5 CLI, 64 usage error")
    ap.add_argument("-h", "--help", action="store_true")
    ap.add_argument("--config", help="TOML config (default: $LATTICE_SIDECAR_CONFIG)")
    ap.add_argument("--init", action="store_true", help="enroll: create the record if it does not exist yet")
    ap.add_argument("--signing-key", help="the ML-DSA-87 private key that signs the record (default: "
                                          "services.signing_key; keep it off the host between enrolments)")
    ap.add_argument("command", nargs="?", choices=("enroll", "rename", "list"))
    ap.add_argument("args", nargs="*")
    return ap


def _locked(cfg):
    return getattr(cfg, "services", None) or Services()


def _listener_named(cfg, name: str) -> Listener:
    for lst in cfg.listeners:
        if lst.name == name:
            if lst.mode != "inbound" or not lst.service_name:
                raise _err(f"{lst.label}: only an inbound listener with a service_name is enrolled")
            return lst
    raise _err("service enroll: no listener has that name (`name` key; names are not shown)")


def _entry(lst: Listener, leaves: dict) -> dict:
    return {"listener": lst.name, "service_name": lst.service_name, "upstream": str(lst.upstream),
            "listener_port": lst.listen.port, "leaf_sha256": leaves, "enrolled_at": _now()}


def _no_clash(rec: dict, lst: Listener) -> None:
    for t in rec["tombstones"]:
        if t["service_name"] == lst.service_name and t["upstream"] != str(lst.upstream):
            raise _err(f"{lst.label}: its service_name is tombstoned for another upstream: a retired name is "
                       "never enrolled to a different upstream")
    for e in rec["services"]:
        if e["listener"] != lst.name and cookie_scope_clash(e["service_name"], lst.service_name):
            raise _err(f"{lst.label}: its service_name shares a cookie scope with an enrolled service of another "
                       "listener")


def enroll(cfg, listener: str, init: bool = False) -> tuple[int, int]:
    """-> (listener index, new record version)."""
    svc = _locked(cfg)
    rec = read_record(svc, missing_ok=True)
    if rec is None:
        if not init:
            raise _err("services.record: does not exist: pass --init to create the first record "
                       "(a lost record also loses its tombstones)")
        rec = {"record": RECORD_FORMAT, "version": 0, "written_at": "", "services": [], "tombstones": []}
    lst = _listener_named(cfg, listener)
    check_leaf_names(lst)
    old = next((e for e in rec["services"] if e["listener"] == lst.name), None)
    if old is None:
        # The listener's `name` key was relabelled: the entry of a listener this
        # config no longer has, for the same service name AND upstream, moves to
        # it. Nothing the lock holds (name, upstream, leaf) changes by that.
        names = {l.name for l in cfg.listeners}
        old = next((e for e in rec["services"] if e["listener"] not in names
                    and e["service_name"] == lst.service_name and e["upstream"] == str(lst.upstream)), None)
    _no_clash({**rec, "services": [e for e in rec["services"] if e is not old]}, lst)
    if old and old["service_name"] != lst.service_name:
        raise _err(f"{lst.where('service_name')}: differs from the name enrolled for this listener: change it "
                   "with `service rename`")
    if old and old["upstream"] != str(lst.upstream):
        raise _err(f"{lst.where('upstream')}: differs from the enrolled upstream: a service that moves gets a new "
                   "name (`service rename`), so the old name never reaches the new upstream")
    rec["services"] = [e for e in rec["services"] if e is not old] + [_entry(lst, leaf_fingerprints(lst))]
    rec["version"] += 1
    rec["written_at"] = _now()
    write_record(svc, rec)
    return lst.index, rec["version"]


def rename(cfg, old: str, new: str) -> tuple[int, int]:
    svc = _locked(cfg)
    old_n = service_name_norm(old, "service rename: <old>")
    new_n = service_name_norm(new, "service rename: <new>")
    if old_n == new_n:
        raise _err("service rename: <old> and <new> are the same name")
    rec = read_record(svc)
    entry = next((e for e in rec["services"] if e["service_name"] == old_n), None)
    if entry is None:
        raise _err("service rename: <old> is not an enrolled service name")
    lst = next((l for l in cfg.listeners if l.name == entry["listener"]), None)
    if lst is None or lst.mode != "inbound":
        raise _err("service rename: the listener enrolled under <old> is not an inbound listener of this config")
    if lst.service_name != new_n:
        raise _err(f"{lst.where('service_name')}: set it to <new> (with a new leaf for <new>) before "
                   "`service rename`")
    check_leaf_names(lst, also_refuse=old_n)
    leaves = leaf_fingerprints(lst)
    if set(leaves.values()) & set(entry["leaf_sha256"].values()):
        raise _err(f"{lst.label}: still serves the leaf enrolled for <old>: a rename needs a new leaf for <new>")
    _no_clash(rec, lst)
    rec["tombstones"].append({"service_name": old_n, "upstream": entry["upstream"], "tombstoned_at": _now(),
                              "renamed_to": new_n})
    rec["services"] = [e for e in rec["services"] if e is not entry] + [_entry(lst, leaves)]
    rec["version"] += 1
    rec["written_at"] = _now()
    write_record(svc, rec)
    return lst.index, rec["version"]


def table(cfg) -> str:
    """`service list`: the enrolled table (verified first) and the tombstones."""
    rec = read_record(_locked(cfg))
    rows = [("SERVICE NAME", "LISTENER", "UPSTREAM", "PORT", "ENROLLED AT", "LEAF SHA-256")]
    for e in sorted(rec["services"], key=lambda e: e["service_name"]):
        leaves = ", ".join(f"{k}:{v}" for k, v in sorted(e["leaf_sha256"].items()))
        rows.append((e["service_name"], e["listener"], e["upstream"],
                     "-" if e["listener_port"] is None else str(e["listener_port"]), e["enrolled_at"], leaves))
    width = [max(len(r[i]) for r in rows) for i in range(len(rows[0]) - 1)]
    out = [f"record version {rec['version']}, written {rec['written_at']}, signature ok (ML-DSA-87)"]
    out += ["  ".join(c.ljust(width[i]) for i, c in enumerate(r[:-1])) + "  " + r[-1] for r in rows]
    if rec["tombstones"]:
        out.append("tombstoned (never enrolled to a different upstream):")
        out += [f"  {t['service_name']} -> {t['renamed_to']}  upstream {t['upstream']}  at {t['tombstoned_at']}"
                for t in rec["tombstones"]]
    return "\n".join(out)


def cli(argv: list[str]) -> int:
    """`<prog> service enroll <listener> | rename <old> <new> | list`."""
    from .logs import install_json_logging, log
    ap = _parser()
    try:
        a = ap.parse_args(argv)
        want = {"enroll": 1, "rename": 2, "list": 0}
        if not a.help and (a.command is None or len(a.args) != want[a.command]):
            raise _UsageError
    except _UsageError:
        sys.stderr.write(ap.format_usage() + f"{ap.prog}: error: unrecognized or invalid arguments "
                         "(not shown); see --help\n")
        return 64
    if a.help:
        ap.print_help()
        return 0
    install_json_logging()
    try:
        cfg = load(a.config)
        if a.signing_key:
            cfg.services = dataclasses.replace(_locked(cfg), signing_key=a.signing_key)
        if a.command == "list":
            print(table(cfg))
            return 0
        if a.command == "enroll":
            idx, version = enroll(cfg, a.args[0], init=a.init)
            print(f"enrolled listener[{idx}]: record version {version} written and signed (ML-DSA-87)")
        else:
            idx, version = rename(cfg, *a.args)
            print(f"renamed the service of listener[{idx}]: old name tombstoned; record version {version} "
                  "written and signed (ML-DSA-87)")
        return 0
    except prof.ProfileError as e:
        log("config_error", level="error", error=safe_reason(e))
        return 3
    except Exception as e:  # noqa: BLE001 - printed via safe_reason, never str(e)
        log("config_error", level="error", error=safe_reason(e))
        return 2
