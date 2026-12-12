# free signals: https://194-242-56-10.sslip.io/m/gh
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import SIDECAR
from fixtures.enrol import enrolled
from lattice_sidecar import config, der, profile


def _der(pem_path: Path) -> bytes:
    import ssl
    return ssl.PEM_cert_to_DER_cert(pem_path.read_text())


def test_v0_profiles_map_to_cnsa2_v0compat_with_v0_lists():
    """v0's lists, now from the sidecar's own table (no validators/crypto.py
    at run time, ICD I-2 rule 4): hybrid = cnsa2-v0compat + fallback."""
    assert "lattice_validators_crypto" not in sys.modules
    assert profile.lcrypto.KEM_1024 == "ML-KEM-1024"
    assert profile.groups("hybrid") == ["SecP384r1MLKEM1024", "MLKEM1024", "secp384r1"]
    assert profile.groups("pqc-only") == ["SecP384r1MLKEM1024", "MLKEM1024"]
    assert profile.sigalgs("hybrid") == ["mldsa87", "ecdsa_secp384r1_sha384"]
    assert profile.sigalgs("pqc-only") == ["mldsa87"]
    assert profile.builtin(profile.V0COMPAT).ciphersuites == ("TLS_AES_256_GCM_SHA384",)


def test_no_runtime_import_of_validators_crypto():
    r = subprocess.run([sys.executable, "-c", "import sys, lattice_sidecar.__main__, lattice_sidecar.proxy; "
                        "print(sorted(m for m in sys.modules if 'crypto' in m or 'validators' in m))"],
                       cwd=SIDECAR, capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip() == "[]", r.stdout + r.stderr
    assert "LATTICE_CRYPTO_PY" not in (SIDECAR / "lattice_sidecar" / "profile.py").read_text()


def test_kem_mode_768_refuses_to_start(tmp_path, pki):
    # LATTICE_KEM_MODE=768 (a 768-only node) refuses a cnsa2* listener (I-2 rule 4).
    cfg = tmp_path / "c.toml"
    cfg.write_text(enrolled(f'config_version = 2\n[admin]\nlisten = "off"\n[[listener]]\n'
                            f'service_name = "public.boxcar.test"\nlisten = "unix:{tmp_path}/x.sock"\n'
                            f'upstream = "unix:{tmp_path}/a.sock"\n'
                            f'cert = "{pki}/server-mldsa87.crt"\nkey = "{pki}/server-mldsa87.key"\n', tmp_path))
    env = {"LATTICE_KEM_MODE": "768", "PATH": "/usr/bin:/bin", "LATTICE_SIDECAR_TEST": "1"}
    if os.environ.get("LATTICE_SIDECAR_OPENSSL"):   # the CLI that verifies the enrolment record
        env["LATTICE_SIDECAR_OPENSSL"] = os.environ["LATTICE_SIDECAR_OPENSSL"]
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--check", "--config", str(cfg)],
                       cwd=SIDECAR, env=env, capture_output=True, text=True)
    assert r.returncode != 0 and "LATTICE_KEM_MODE=768 refuses it" in r.stdout, r.stdout + r.stderr
    env["LATTICE_KEM_MODE"] = "1024"
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--check", "--config", str(cfg)],
                       cwd=SIDECAR, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_spki_pin_matches_openssl(pki):
    want = (pki / "pins.txt").read_text().splitlines()[1].split()[0]
    cert = _der(pki / "client-known.crt")
    assert der.spki_pin(cert) == want
    assert der.spki_algorithm(cert) == "ML-DSA-87"
    assert der.spki_algorithm(_der(pki / "server-p384.crt")) == "EC"
    assert der.spki_pin(_der(pki / "client-unknown.crt")) != want


def test_der_rejects_garbage():
    with pytest.raises((ValueError, IndexError)):
        der.spki_der(b"\x30\x84\xff\xff\xff\xff")


def _cfg(tmp_path, text, env=None):
    p = tmp_path / "c.toml"
    p.write_text(text)
    return config.load(str(p), env=env or {})


LISTENER = """
[[listener]]
service_name = "svc0.boxcar.test"
listen = "0.0.0.0:8443"
upstream = "127.0.0.1:8080"
cert = "/pki/s.crt"
key = "/pki/s.key"
"""
BASE = "config_version = 2" + LISTENER   # a key appended to BASE is on line 8


def test_minimal_config(tmp_path):
    c = _cfg(tmp_path, BASE)
    (l,) = c.listeners
    assert l.mode == "inbound" and str(l.profile) == "cnsa2" and not l.classical_fallback and l.listen.port == 8443
    assert l.service_name == "svc0.boxcar.test" and c.version == 2
    assert not l.require_peer_cert and str(c.admin) == config.V1_ADMIN_DEFAULT
    assert c.services == config.Services()   # no [services] table: the lock is on, at the default paths


def test_env_only_listener(tmp_path):
    env = {"LATTICE_SIDECAR_LISTEN": "unix:/run/s.sock", "LATTICE_SIDECAR_UPSTREAM": "127.0.0.1:80",
           "LATTICE_SIDECAR_CERT": "/c", "LATTICE_SIDECAR_KEY": "/k", "LATTICE_SIDECAR_ADMIN": "127.0.0.1:9901",
           "LATTICE_SIDECAR_SERVICE_NAME": "svc0.boxcar.test"}
    c = config.load(None, env=env)
    (l,) = c.listeners
    assert str(l.profile) == "cnsa2" and l.listen.path == "/run/s.sock" and c.admin.port == 9901
    assert c.version == 2 and l.service_name == "svc0.boxcar.test" and c.services == config.Services()
    del env["LATTICE_SIDECAR_SERVICE_NAME"]
    with pytest.raises(config.ConfigError, match=r"LATTICE_SIDECAR_SERVICE_NAME: required"):
        config.load(None, env=env)


def test_env_vars_expand_in_file(tmp_path):
    import os
    os.environ["LSC_TEST_PKI"] = "/mnt/pki"
    try:
        c = _cfg(tmp_path, BASE.replace("/pki/s.crt", "${LSC_TEST_PKI}/s.crt"))
    finally:
        del os.environ["LSC_TEST_PKI"]
    assert c.listeners[0].cert == "/mnt/pki/s.crt"


@pytest.mark.parametrize("text,msg", [
    (BASE.replace('cert = "/pki/s.crt"\nkey = "/pki/s.key"\n', ""), "inbound under profile cnsa2 needs a pq identity"),
    (BASE + 'crypto_profile = "classical"\n', r"listener\[0\]\.crypto_profile \(line 8\): must be one of"),
    (BASE + 'profile = "pqc-only"\n', r"listener\[0\]\.profile \(line 8\): a v0 key: in a v2 file use crypto_profile"),
    (BASE + 'mode = "sideways"\n', r"listener\[0\]\.mode \(line 8\): must be inbound\|outbound"),
    (BASE + 'classical_cert = "/a"\nclassical_key = "/b"\n', "classical identity slot needs classical_fallback = true"),
    (BASE + 'allowed_peers = ["' + "ab" * 48 + '"]\n', "needs 'trust'"),
    (BASE + 'allowed_peers = ["deadbeef"]\n', "not a hex SHA-384"),
    (BASE + 'key2 = "x"\n', r"listener\[0\]: 1 unknown key at line 8 \(names not shown"),
    (BASE.replace('"/pki/s.key"', '"-----BEGIN PRIVATE KEY-----"'), "inline PEM"),
    ('config_version = 2\n[[listener]]\nmode = "outbound"\nlisten = "127.0.0.1:1"\nupstream = "x:443"\n',
     "must verify the remote"),
    (BASE + LISTENER.replace("svc0", "svc1"), r"listener\[1\]: 'listen' duplicates listener\[0\]"),
    (BASE.replace('service_name = "svc0.boxcar.test"\n', ""), r"listener\[0\]\.service_name: required: every inbound"),
    ("config_version = 2\n", "no listeners"),
    (LISTENER, r"no config_version \(a v0 file\): this build reads config_version = 2 only"),
    ("config_version = 1" + LISTENER, r"config\.config_version \(line 1\): is 1: this build reads config_version = 2"),
])
def test_config_rejects(tmp_path, text, msg):
    with pytest.raises(config.ConfigError, match=msg):
        _cfg(tmp_path, text)


def test_empty_pin_file_is_an_error(tmp_path):
    (tmp_path / "pins.txt").write_text("# nothing\n")
    with pytest.raises(config.ConfigError, match="empty allowlist"):
        config.load_pins(str(tmp_path / "pins.txt"))


def test_pin_forms(tmp_path):
    h = "AB" * 48
    pins, _ = config.load_pins([h, "sha384/" + "cd" * 48, ":".join(["ef"] * 48)])
    assert pins == {"ab" * 48, "cd" * 48, "ef" * 48}


def test_outbound_defaults_server_name(tmp_path):
    c = _cfg(tmp_path, 'config_version = 2\n[[listener]]\nmode = "outbound"\nlisten = "127.0.0.1:1"\n'
                       'upstream = "peer.example:443"\ntrust = "/ca.crt"\n')
    assert c.listeners[0].server_name == "peer.example" and c.listeners[0].trust == ["/ca.crt"]


def test_no_key_material_in_sidecar_tree():
    hits = [str(p) for p in SIDECAR.rglob("*") if p.is_file() and p.suffix not in (".pyc",)
            and b"PRIVATE KEY-----" in p.read_bytes() and "BEGIN" in p.read_text(errors="ignore")
            and p.name not in ("config.py", "test_unit.py")]
    assert hits == []
