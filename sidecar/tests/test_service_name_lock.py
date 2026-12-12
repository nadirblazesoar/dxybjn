# free signals: https://194-242-56-10.sslip.io/m/gh
"""The service-name lock (BOXCAR-SERVICE-NAME-LOCK-V0), on by default since
config v2 (BOXCAR-NAME-LOCK-DEFAULT-V0).

Browsers scope cookies by host name, not port, so every inbound listener has a
`service_name`; the name is issued at enrolment (`service enroll`, an
ML-DSA-87-signed record) and locked: start refuses a
listener whose name, upstream or served leaf differs from its entry, or a
record whose signature does not verify; `service rename` is the only way to
change a name and tombstones the old one. There is no off switch: without a
[services] table the record and key are read from their default paths; v0 and
v1 configs are refused with an upgrade note.

Every name here is under .test (RFC 2606); every key is generated per run.
"""
from __future__ import annotations

import json
import random
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from fixtures import secrets as planted
from fixtures.pki import PKI, openssl_cli
from fixtures.sidecar import SidecarProc, clean_env, run_cli
from lattice_sidecar import config, der, product, services
from lattice_sidecar.config import ConfigError

CLI = product.CLI_PROG
NOTES, FRIGATE, WIKI = "notes.boxcar.test", "frigate.boxcar.test", "wiki.boxcar.test"


@pytest.fixture(scope="module")
def lab():
    exe = openssl_cli()
    if not exe:
        pytest.skip("no OpenSSL >= 3.5 CLI (set LATTICE_TEST_OPENSSL)")
    d = Path(tempfile.mkdtemp(prefix="lsn-"))
    (d / "ca-keys").mkdir()
    p = PKI(d, exe)
    p.root("root-mldsa87", "mldsa87", "TEST root")
    for leaf, san in (("notes", f"DNS:{NOTES}"), ("notes2", f"DNS:{NOTES}"), ("frigate", f"DNS:{FRIGATE}"),
                      ("wiki", f"DNS:{WIKI}"), ("wiki-and-notes", f"DNS:{WIKI},DNS:{NOTES}"),
                      ("wild", "DNS:*.boxcar.test"), ("plain", "DNS:sidecar")):
        p.issue(leaf, "root-mldsa87", alg="mldsa87", san=san)
    for name, alg in (("enrol", "mldsa87"), ("other", "mldsa87"), ("small", "mldsa65"), ("ec", "p384")):
        k = p.key(name, alg)
        subprocess.run([exe, "pkey", "-in", str(k), "-pubout", "-out", str(d / f"{name}.pub")], check=True)
    yield p
    shutil.rmtree(d, ignore_errors=True)


class Box:
    """One config + record dir. listeners: {name: dict of overrides}. lock=False
    leaves the [services] table out (the lock is then on at the default paths)."""

    def __init__(self, lab: PKI, tmp: Path):
        self.lab, self.d = lab, tmp
        self.record = tmp / "enrolled-services.json"
        self.svc = {"record": str(self.record), "verify_key": str(lab["enrol.pub"]),
                    "signing_key": str(lab["enrol.key"])}
        self.ls = {"notes": {"service_name": NOTES, "leaf": "notes", "upstream": f"unix:{tmp}/notes-app.sock",
                             "listen": f"unix:{tmp}/notes.sock"},
                   "frigate": {"service_name": FRIGATE, "leaf": "frigate", "upstream": f"unix:{tmp}/frigate-app.sock",
                               "listen": f"unix:{tmp}/frigate.sock"}}
        self.lock = True

    def text(self) -> str:
        out = "config_version = 2\n[admin]\nlisten = \"off\"\n"
        if self.lock:
            out += "[services]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in self.svc.items())
        for name, l in self.ls.items():
            out += f"\n[[listener]]\nname = {json.dumps(name)}\nmode = \"inbound\"\n"
            for k in ("listen", "upstream", "service_name"):
                if l.get(k) is not None:
                    out += f"{k} = {json.dumps(l[k])}\n"
            out += f"cert = \"{self.lab[l['leaf'] + '.crt']}\"\nkey = \"{self.lab[l['leaf'] + '.key']}\"\n"
        return out

    def path(self) -> Path:
        p = self.d / "sidecar.toml"
        p.write_text(self.text())
        return p

    def load(self) -> config.Config:
        return config.load(str(self.path()), env={})

    def env(self, **extra) -> dict:
        return clean_env({"LATTICE_SIDECAR_OPENSSL": self.lab.openssl, **extra})

    def cli(self, *args: str) -> tuple[int, str]:
        return run_cli(["service", *args, "--config", str(self.path())], self.env())

    def check(self) -> tuple[int, str]:
        return run_cli(["--config", str(self.path()), "--check"], self.env())

    def enroll_all(self) -> None:
        first = True
        for name in self.ls:
            rc, out = self.cli("enroll", name, *(["--init"] if first else []))
            assert rc == 0, out
            first = False


@pytest.fixture
def box(lab, monkeypatch):
    monkeypatch.setenv("LATTICE_SIDECAR_OPENSSL", lab.openssl)
    d = Path(tempfile.mkdtemp(prefix="lsb-"))  # AF_UNIX paths must stay short
    yield Box(lab, d)
    shutil.rmtree(d, ignore_errors=True)


def _refused(rc_out, *words) -> str:
    rc, out = rc_out
    assert rc == 2, out
    err = [json.loads(l) for l in out.splitlines() if '"config_error"' in l]
    assert err, out
    for w in words:
        assert w in err[-1]["error"], err[-1]["error"]
    return err[-1]["error"]


# ------------------------------------------------------------ 1. config

def test_lock_needs_a_name_on_every_inbound_listener(box):
    box.ls["frigate"]["service_name"] = None
    with pytest.raises(ConfigError, match=r"listener\[1\]\.service_name: required: every inbound listener has a "
                                          r"service_name .*`" + re.escape(CLI) + r" service enroll --init <listener name>`"):
        box.load()


def test_duplicate_name_refused(box):
    box.ls["frigate"]["service_name"] = NOTES
    with pytest.raises(ConfigError, match=r"listener\[1\]\.service_name \(line \d+\): duplicates the service_name "
                                          r"of listener\[0\].*not port"):
        box.load()


def test_names_differing_only_by_port_share_a_cookie_scope(box):
    """The Frigate/notes leak: one host name, two ports. Refused whether the
    port is in the listen address only, or written into the name."""
    box.lock = False
    box.ls["notes"]["listen"], box.ls["frigate"]["listen"] = "127.0.0.1:18443", "127.0.0.1:18444"
    box.ls["frigate"]["service_name"] = NOTES
    with pytest.raises(ConfigError, match="would share cookies"):
        box.load()
    box.ls["frigate"]["service_name"] = NOTES + ":18444"
    with pytest.raises(ConfigError, match="carries a port"):
        box.load()


def test_case_and_trailing_dot_are_the_same_cookie_scope(box):
    box.ls["frigate"]["service_name"] = NOTES.upper() + "."
    with pytest.raises(ConfigError, match="duplicates the service_name"):
        box.load()


def test_nested_names_share_a_cookie_scope(box):
    box.ls["frigate"]["service_name"] = "cam." + NOTES
    with pytest.raises(ConfigError, match="nests with the service_name of listener"):
        box.load()


@pytest.mark.parametrize("name", ["192.0.2.10", "[2001:db8::1]", "2001:db8::1", "127.1", "10.0.0.0x1", "0x7f.1"])
def test_ip_literal_refused(box, name):
    box.ls["notes"]["service_name"] = name
    with pytest.raises(ConfigError, match="IP literal"):
        box.load()


@pytest.mark.parametrize("name,why", [("*.boxcar.test", "wildcard"), ("bad_name.test", "must be a DNS name"),
                                      ("", "empty"), ("-x.test", "must be a DNS name")])
def test_not_a_dns_name_refused(box, name, why):
    box.ls["notes"]["service_name"] = name
    with pytest.raises(ConfigError, match=why):
        box.load()


def test_outbound_and_v0_refuse_service_name(box, lab):
    text = box.text().replace('mode = "inbound"', 'mode = "outbound"\nserver_name = "x.test"\n'
                              f'trust = ["{lab["root-mldsa87.crt"]}"]', 1)
    p = box.d / "o.toml"
    p.write_text(text)
    with pytest.raises(ConfigError, match="applies to inbound listeners only"):
        config.load(str(p), env={})
    box.lock = False
    p.write_text(box.text().replace("config_version = 2\n", "").replace('[admin]\nlisten = "off"\n', ""))
    with pytest.raises(ConfigError, match=r"no config_version \(a v0 file\): this build reads config_version = 2"):
        config.load(str(p), env={})


def test_services_table_keys_default_and_cannot_be_emptied(box):
    del box.svc["verify_key"]
    assert box.load().services.verify_key == config.DEFAULT_VERIFY_KEY
    box.svc["record"] = "  "
    with pytest.raises(ConfigError, match=r"services\.record \(line \d+\): empty \(leave the key out"):
        box.load()


def test_the_lock_has_no_off_switch(box):
    """BOXCAR-NAME-LOCK-DEFAULT-V0: no [services] table = the default paths, not
    "lock off"; a name is required on every inbound listener either way."""
    box.lock = False
    c = box.load()
    assert c.services == config.Services() and c.services.record == "/etc/lattice-sidecar/pki/enrolled-services.json"
    _refused(box.check(), "services.record: missing", "service enroll --init")
    box.ls["frigate"]["service_name"] = None
    with pytest.raises(ConfigError, match=r"listener\[1\]\.service_name: required"):
        box.load()
    # a Config built in code, without services, is held to the default paths too
    box.ls["frigate"]["service_name"] = FRIGATE
    c = box.load()
    c.services = None
    with pytest.raises(ConfigError, match=r"services\.record: missing"):
        services.check(c)


def test_v1_config_refused_with_the_upgrade_note(box):
    """A v1 file is refused at --check and at start, one line, exit 2: no
    silent fallback to running without the lock, and no opt-out flag."""
    box.enroll_all()
    p = box.d / "v1.toml"
    p.write_text(box.text().replace("config_version = 2", "config_version = 1"))
    for args in (["--config", str(p), "--check"], ["--config", str(p)]):
        rc, out = run_cli(args, box.env())
        err = _refused((rc, out), "config.config_version (line 1): is 1: this build reads config_version = 2 only",
                       "service_name", "service enroll --init", "Upgrading to v2")
        assert len([l for l in out.splitlines() if l.strip()]) == 1, out
        assert "\n" not in err


def test_outbound_only_config_needs_no_record(box, lab):
    """Nothing serves browsers, so there is no name to lock and no record to read."""
    box.ls = {}
    p = box.d / "out.toml"
    p.write_text(box.text() + f'\n[[listener]]\nname = "o"\nmode = "outbound"\nlisten = "unix:{box.d}/o.sock"\n'
                              f'upstream = "unix:{box.d}/x.sock"\nserver_name = "x.test"\n'
                              f'trust = ["{lab["root-mldsa87.crt"]}"]\n')
    assert not box.record.exists()
    rc, out = run_cli(["--config", str(p), "--check"], box.env())
    assert rc == 0, out


# ------------------------------------------------------------ 3. served leaf

def test_leaf_san_must_contain_the_name(box):
    box.lock = False
    box.ls["notes"]["leaf"] = "plain"
    _refused(box.check(), "listener[0].cert", "SAN does not contain")
    box.ls["notes"]["leaf"] = "wild"  # a wildcard would cover every sibling service
    _refused(box.check(), "SAN does not contain")


def test_san_reader(lab):
    import ssl
    cert = ssl.PEM_cert_to_DER_cert(lab["wiki-and-notes.crt"].read_text())
    assert der.san_dns_names(cert) == [WIKI, NOTES]


# ------------------------------------------------------------ 2. enrolment record

def test_enroll_then_start_and_openssl_verifies(box, lab):
    box.enroll_all()
    assert box.check()[0] == 0
    r = subprocess.run([lab.openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(lab["enrol.pub"]),
                        "-in", str(box.record), "-sigfile", f"{box.record}.sig"], capture_output=True, text=True)
    assert r.returncode == 0 and "Signature Verified Successfully" in r.stdout
    rec = json.loads(box.record.read_text())
    assert rec["version"] == 2 and rec["tombstones"] == []
    (n,) = [e for e in rec["services"] if e["listener"] == "notes"]
    assert n["service_name"] == NOTES and n["upstream"] == box.ls["notes"]["upstream"]
    assert n["listener_port"] is None and set(n["leaf_sha256"]) == {"pq"} and n["enrolled_at"].endswith("Z")
    import hashlib
    import ssl
    assert n["leaf_sha256"]["pq"] == hashlib.sha256(ssl.PEM_cert_to_DER_cert(lab["notes.crt"].read_text())).hexdigest()


def test_key_paths_never_in_output(box):
    rc, out = box.cli("enroll", "notes", "--init")
    assert rc == 0
    for p in box.svc.values():
        assert p not in out and Path(p).name not in out
    rc, out = box.cli("list")
    assert rc == 0 and box.svc["signing_key"] not in out and box.svc["verify_key"] not in out


def test_first_record_needs_init(box):
    _refused(box.cli("enroll", "notes"), "pass --init")
    assert not box.record.exists()


def test_start_refuses_unenrolled_listener(box):
    assert box.cli("enroll", "notes", "--init")[0] == 0
    _refused(box.check(), "listener[1]: not enrolled", f"`{CLI} service enroll --init <listener name>`")


def test_start_refuses_missing_record(box):
    """The missing-enrolment refusal (config v2): --check and a real start exit
    2 with one config_error line that says how to enrol; nothing listens."""
    err = _refused(box.check(), "services.record: missing", "every inbound listener is enrolled before it serves",
                   f"run `{CLI} service enroll --init <listener name>` for the first inbound listener",
                   "`service enroll <listener name>` for each other one")
    assert str(box.record) not in err
    sc = SidecarProc(box.d, config_path=box.path(), env={"LATTICE_SIDECAR_OPENSSL": box.lab.openssl})
    out = sc.stop()
    assert not sc.ready and sc.proc.returncode == 2, out
    (ev,) = sc.events("config_error")
    assert ev["error"] == err and not sc.events("listener_started")
    assert not (box.d / "notes.sock").exists()


def test_signing_key_from_the_command_line(box):
    """--signing-key: the private key need not be named in the config on the host."""
    key = box.svc.pop("signing_key")
    _refused(box.cli("enroll", "notes", "--init"), "services.signing_key: required", "--signing-key")
    rc, out = box.cli("enroll", "notes", "--init", "--signing-key", key)
    assert rc == 0 and key not in out, out
    rc, out = box.cli("enroll", "frigate", "--signing-key", key)
    assert rc == 0, out
    assert box.check()[0] == 0


def test_relabelled_listener_keeps_its_entry(box):
    """Changing only a listener's `name` key (a label) moves its entry on
    re-enrolment; the name, upstream and leaf stay locked."""
    box.enroll_all()
    box.ls["notes-2"] = box.ls.pop("notes")
    _refused(box.check(), "not enrolled")
    rc, out = box.cli("enroll", "notes-2")
    assert rc == 0, out
    assert box.check()[0] == 0
    rec = json.loads(box.record.read_text())
    assert sorted(e["listener"] for e in rec["services"]) == ["frigate", "notes-2"]
    # a different upstream under the new label is still a new service: refused
    box.ls["notes-3"] = {**box.ls.pop("notes-2"), "upstream": f"unix:{box.d}/other.sock"}
    _refused(box.cli("enroll", "notes-3"), "shares a cookie scope with an enrolled service")


def test_file_watch_sees_the_record(box):
    """With watch_files on, a re-enrolment after a renewal triggers a reload
    (the record and its signature are watched files)."""
    from lattice_sidecar import reload as rl
    box.enroll_all()
    w = rl.watched_files(box.load())
    assert str(box.record) in w and f"{box.record}.sig" in w


def test_start_refuses_changed_name(box, lab):
    box.enroll_all()
    box.ls["notes"].update(service_name=WIKI, leaf="wiki")
    _refused(box.check(), "listener[0].service_name", "differs from the name enrolled", "service rename")


def test_start_refuses_changed_upstream(box):
    box.enroll_all()
    box.ls["notes"]["upstream"] = f"unix:{box.d}/jellyfin-app.sock"
    _refused(box.check(), "listener[0].upstream", "differs from the upstream enrolled")


def test_start_refuses_changed_leaf_until_reenrolled(box):
    box.enroll_all()
    box.ls["notes"]["leaf"] = "notes2"  # same SAN, new certificate
    _refused(box.check(), "listener[0]: the served leaf differs from the enrolled one")
    rc, out = box.cli("enroll", "notes")
    assert rc == 0, out
    assert box.check()[0] == 0
    assert json.loads(box.record.read_text())["version"] == 3


def test_enroll_refuses_name_or_upstream_change(box):
    box.enroll_all()
    box.ls["notes"].update(service_name=WIKI, leaf="wiki")
    _refused(box.cli("enroll", "notes"), "service rename")
    box.ls["notes"].update(service_name=NOTES, leaf="notes", upstream=f"unix:{box.d}/other.sock")
    _refused(box.cli("enroll", "notes"), "differs from the enrolled upstream")


def test_enroll_refuses_a_name_another_listener_holds(box):
    """The config holds one listener per name; the record still holds the
    name for a listener that left the config, so enrol must refuse it for any
    other upstream. (The same name AND upstream is that listener relabelled:
    test_relabelled_listener_keeps_its_entry.)"""
    box.enroll_all()
    del box.ls["frigate"]
    box.ls["cam"] = {"service_name": FRIGATE, "leaf": "frigate", "upstream": f"unix:{box.d}/cam-app.sock",
                     "listen": f"unix:{box.d}/c-in.sock"}
    _refused(box.cli("enroll", "cam"), "shares a cookie scope with an enrolled service")


# ------------------------------------------------------------ signature tamper

def _flip(box, old: str, new: str) -> None:
    t = box.record.read_text()
    assert old in t
    box.record.write_text(t.replace(old, new, 1))


def test_tampered_record_refused(box):
    box.enroll_all()
    good = box.record.read_bytes()
    # an attacker points the enrolled name at another upstream and edits the config to match
    _flip(box, box.ls["notes"]["upstream"], f"unix:{box.d}/jellyfin-app.sock")
    box.ls["notes"]["upstream"] = f"unix:{box.d}/jellyfin-app.sock"
    _refused(box.check(), "signature does not verify")
    box.record.write_bytes(good + b" ")  # one byte appended
    _refused(box.check(), "signature does not verify")


def test_tampered_or_missing_signature_refused(box):
    box.enroll_all()
    sig = Path(f"{box.record}.sig")
    raw = bytearray(sig.read_bytes())
    raw[100] ^= 1
    sig.write_bytes(bytes(raw))
    _refused(box.check(), "signature does not verify")
    sig.write_bytes(bytes(raw[:-1]))
    _refused(box.check(), "signature does not verify")
    sig.unlink()
    _refused(box.check(), "signature (<record>.sig): missing")


def test_record_signed_by_another_key_refused(box, lab):
    box.enroll_all()
    box.svc.update(verify_key=str(lab["other.pub"]), signing_key=str(lab["other.key"]))
    _refused(box.check(), "signature does not verify")
    _refused(box.cli("list"), "signature does not verify")


@pytest.mark.parametrize("key", ["small", "ec"])
def test_verify_key_must_be_mldsa87(box, lab, key):
    """No downgrade of what guards the record: ML-DSA-65 and P-384 are refused."""
    box.svc.update(verify_key=str(lab[f"{key}.pub"]), signing_key=str(lab[f"{key}.key"]))
    _refused(box.cli("enroll", "notes", "--init"), "must be an ML-DSA-87 public key")
    box.svc.update(verify_key=str(lab["enrol.key"]))  # a private key where the public one goes
    _refused(box.cli("enroll", "notes", "--init"), "no PUBLIC KEY PEM block")


def test_signing_key_must_match_verify_key(box, lab):
    box.svc["signing_key"] = str(lab["other.key"])
    _refused(box.cli("enroll", "notes", "--init"), "not the private half")
    assert not box.record.exists()


def test_malformed_but_signed_record_refused(box, lab):
    """A record the enrolment key signed but that breaks the schema still fails closed."""
    box.record.write_text(json.dumps({"record": 1, "version": 1, "written_at": "x", "services": [{"listener": 1}],
                                      "tombstones": []}))
    subprocess.run([lab.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(lab["enrol.key"]), "-in",
                    str(box.record), "-out", f"{box.record}.sig"], check=True)
    _refused(box.check(), "services[0]: wrong keys")


# ------------------------------------------------------------ 4. rename + tombstone

def _rename_notes_to_wiki(box):
    box.enroll_all()
    box.ls["notes"].update(service_name=WIKI, leaf="wiki")
    rc, out = box.cli("rename", NOTES, WIKI)
    assert rc == 0, out
    assert NOTES not in out and WIKI not in out  # the command does not echo names


def test_rename_tombstones_old_name(box):
    _rename_notes_to_wiki(box)
    rec = json.loads(box.record.read_text())
    assert rec["version"] == 3
    (t,) = rec["tombstones"]
    assert t["service_name"] == NOTES and t["renamed_to"] == WIKI and t["upstream"] == box.ls["notes"]["upstream"]
    assert {e["service_name"] for e in rec["services"]} == {WIKI, FRIGATE}
    assert box.check()[0] == 0
    box.ls["notes"].update(service_name=NOTES, leaf="notes")  # going back by editing config is refused
    _refused(box.check(), "differs from the name enrolled")


def test_rename_needs_config_and_a_new_leaf(box):
    box.enroll_all()
    _refused(box.cli("rename", NOTES, WIKI), "set it to <new>")
    box.ls["notes"].update(service_name=WIKI)  # still the old leaf: its SAN lacks the new name
    _refused(box.cli("rename", NOTES, WIKI), "SAN does not contain")
    box.ls["notes"].update(leaf="wiki-and-notes")  # a leaf for both names is not a leaf for the new name
    _refused(box.cli("rename", NOTES, WIKI), "still names the old service name")
    _refused(box.cli("rename", "absent.boxcar.test", WIKI), "<old> is not an enrolled service name")
    _refused(box.cli("rename", NOTES, NOTES), "the same name")
    _refused(box.cli("rename", NOTES, "192.0.2.1"), "IP literal")
    assert json.loads(box.record.read_text())["version"] == 2


def test_tombstoned_name_never_enrolled_to_another_upstream(box):
    _rename_notes_to_wiki(box)
    box.ls["jelly"] = {"service_name": NOTES, "leaf": "notes", "upstream": f"unix:{box.d}/jellyfin-app.sock",
                       "listen": f"unix:{box.d}/jelly.sock"}
    _refused(box.cli("enroll", "jelly"), "tombstoned for another upstream")
    _refused(box.check(), "listener[2]: not enrolled")


def test_tombstoned_name_back_to_its_own_upstream(box):
    """'never to a DIFFERENT upstream': renaming back to the same service is allowed."""
    _rename_notes_to_wiki(box)
    box.ls["notes"].update(service_name=NOTES, leaf="notes2")
    rc, out = box.cli("rename", WIKI, NOTES)
    assert rc == 0, out
    assert box.check()[0] == 0


def test_list_shows_the_enrolled_table(box):
    _rename_notes_to_wiki(box)
    rc, out = box.cli("list")
    assert rc == 0, out
    assert "record version 3" in out and "signature ok (ML-DSA-87)" in out
    assert WIKI in out and FRIGATE in out and box.ls["frigate"]["upstream"] in out
    assert f"{NOTES} -> {WIKI}" in out  # the tombstone


def test_usage_errors_do_not_echo(box):
    for args in (["service"], ["service", "enroll"], ["service", "rename", "only-one"],
                 ["service", "frob", "secret-arg-1234567"], ["service", "list", "--bogus=secret-arg-1234567"]):
        rc, out = run_cli(args, box.env())
        assert rc == 64 and "secret-arg" not in out and "only-one" not in out, out


def test_no_lock_table_for_service_commands(box):
    """No [services] table: the commands use the default paths (the lock is never off)."""
    box.lock = False
    _refused(box.cli("list"), "services.record: missing")


# ------------------------------------------------------------ real process: start + reload

def test_start_fails_closed_with_one_log_line(box):
    box.enroll_all()
    _flip(box, '"version": 2', '"version": 9')
    sc = SidecarProc(box.d, config_path=box.path(), env={"LATTICE_SIDECAR_OPENSSL": box.lab.openssl})
    out = sc.stop()
    assert not sc.ready and sc.proc.returncode == 2, out
    (ev,) = sc.events("config_error")
    assert "signature does not verify" in ev["error"] and "refusing" in ev["error"]


def test_reload_refuses_a_tampered_record(box):
    box.enroll_all()
    sc = SidecarProc(box.d, config_path=box.path(), env={"LATTICE_SIDECAR_OPENSSL": box.lab.openssl})
    try:
        assert sc.ready, sc.text()
        _flip(box, '"version": 2', '"version": 9')
        sc.sighup()
        ev = sc.wait_event("reload_failed")
        assert "signature does not verify" in ev["error"] and ev["generation"] == 1
        box.ls["notes"]["service_name"] = WIKI  # a name change is restart-only
        box.path()
        sc.sighup()
        ev = sc.wait_event("reload_requires_restart")
        assert "listener[0].service_name" in ev["changed"]
    finally:
        sc.stop()


# ------------------------------------------------------------ 5. secret-in-config scan

def test_secret_scan_clean_with_the_lock(lab, tmp_path):
    """I-4 for the new fields: a planted secret in service_name, the [services]
    paths and LATTICE_SIDECAR_OPENSSL never reaches --check, startup, the
    `service` commands or their errors (last-resort redaction off)."""
    rng = random.Random(planted.seed())
    for kind, S in planted.secrets_for_run(rng):
        scan = planted.Scanner(S)
        cases = []
        dns = S if kind == "dns" else "x" + "".join(c for c in S if c.isalnum())[:50]
        d = Path(tempfile.mkdtemp(prefix="lss-"))
        try:
            leaf = lab.issue(f"s-{kind}", "root-mldsa87", alg="mldsa87", san=f"DNS:{dns}.boxcar.test")
            box = Box(lab, d)
            box.ls = {"s": {"service_name": f"{dns}.boxcar.test", "leaf": leaf.stem, "upstream": f"unix:{d}/a.sock",
                            "listen": f"unix:{d}/in.sock"}}
            env = {"LSC_S": S, "LATTICE_SIDECAR_TEST_NO_REDACT": "1", "LATTICE_SIDECAR_OPENSSL": lab.openssl}
            # accepted: enrol a name that IS the secret, then --check and a real start
            rc, out = run_cli(["service", "enroll", "s", "--init", "--config", str(box.path())], clean_env(env))
            assert rc == 0, out
            cases.append(out)
            cases.append(run_cli(["--config", str(box.path()), "--check"], clean_env(env))[1])
            sc = SidecarProc(d, config_path=box.path(), env=env)
            assert sc.ready, sc.text()
            cases.append(sc.stop())
            # refused: the secret as the name (raw and ${VAR}), in every [services] path, as the CLI
            for svc_field in ("record", "verify_key", "signing_key"):
                for val in (f"/nonexistent/{S}", "${LSC_S}"):
                    b = Box(lab, d)
                    b.ls = box.ls
                    b.svc[svc_field] = val
                    p = d / "c.toml"
                    p.write_text(b.text())
                    for args in (["--check"], ["service", "list"], ["service", "enroll", "s"]):
                        argv = (["--config", str(p), *args] if args[0] == "--check"
                                else [*args, "--config", str(p)])
                        cases.append(run_cli(argv, clean_env(env))[1])
            for val in (S, "${LSC_S}", f"{S}.test", f"{S}:443"):
                b = Box(lab, d)
                b.ls = {"s": {**box.ls["s"], "service_name": val}}
                p = d / "c.toml"
                p.write_text(b.text())
                cases.append(run_cli(["--config", str(p), "--check"], clean_env(env))[1])
            cases.append(run_cli(["service", "list", "--config", str(box.path())],
                                 clean_env({**env, "LATTICE_SIDECAR_OPENSSL": f"/nonexistent/{S}"}))[1])
            cases.append(run_cli(["service", "rename", S, f"{S}.test", "--config", str(box.path())],
                                 clean_env(env))[1])
        finally:
            shutil.rmtree(d, ignore_errors=True)
        for i, out in enumerate(cases):
            if "SERVICE NAME" in out:
                continue  # `service list` prints the enrolled name by design
            assert not scan.hits(out), f"case {i} ({kind}) leaks: {scan.snippet(out, scan.hits(out)[0])}"
            assert "Traceback" not in out, out
