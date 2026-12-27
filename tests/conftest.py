import io
import json
import sqlite3
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from mox import scanner


def _write(root: Path, rel: str, content: str | bytes):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(content, encoding="utf-8")


def _make_self_signed(priv, cn: str, days_before: int = -1, days_after: int = 365) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=days_before))
        .not_valid_after(now + timedelta(days=days_after))
        .sign(priv, hashes.SHA256())
    )


def _build_synthetic_target(root: Path) -> Path:
    """Create a self-contained test fixture covering all 7 scan planes (no production demo code)."""
    root.mkdir(parents=True, exist_ok=True)

    # Code plane (Python + Go + Terraform)
    _write(root, "app/legacy_crypto.py", (
        "import hashlib\n"
        "from Crypto.Cipher import DES\n"
        "def bad_hash(data): return hashlib.md5(data).hexdigest()\n"
        "def bad_key(): return RSA.generate(1024)\n"
    ))
    _write(root, "services/ecdsa.go", (
        'package main\n'
        'import ("crypto/ecdsa"; "crypto/elliptic"; "crypto/rand")\n'
        'func gen() { ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }\n'
    ))
    _write(root, "infra/kms.tf", (
        'resource "aws_kms_key" "signing" {\n'
        '  key_usage                = "SIGN_VERIFY"\n'
        '  customer_master_key_spec = "RSA_2048"\n'
        '}\n'
    ))

    # Dependencies plane
    _write(root, "package.json", json.dumps({
        "name": "fixture-app",
        "dependencies": {"node-forge": "1.3.1"},
    }, indent=2))
    _write(root, "package-lock.json", json.dumps({
        "name": "fixture-app",
        "lockfileVersion": 3,
        "packages": {
            "node_modules/node-forge": {"version": "1.3.1"},
        },
    }, indent=2))

    # Configs plane (weak + hybrid edge nginx)
    _write(root, "conf/nginx.conf", (
        "server {\n"
        "  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
        "  ssl_ciphers DES-CBC3-SHA:AES128-SHA;\n"
        "}\n"
    ))
    _write(root, "conf/nginx-edge.conf", (
        "server {\n"
        "  ssl_protocols TLSv1.3;\n"
        "  ssl_ecdh_curve X25519MLKEM768:X25519;\n"
        "}\n"
    ))

    # Binaries plane (ELF magic + embedded OpenSSL banner)
    _write(root, "bin/libssl_stub.so", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16 + b"OpenSSL 1.1.1k  25 Mar 2021\x00")

    # Certificates plane: api-gw RSA-2048 keypair (shared with PKCS#12 + container layer)
    api_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    api_cert = _make_self_signed(api_key, "api-gw.internal")
    api_cert_pem = api_cert.public_bytes(serialization.Encoding.PEM)
    api_key_pem = api_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _write(root, "certs/api-gw.crt", api_cert_pem)
    _write(root, "certs/api-gw.key", api_key_pem)

    # PKCS#12 keystore holding the same RSA-2048 key + cert (unencrypted for test inspection)
    p12_bytes = pkcs12.serialize_key_and_certificates(
        b"app",
        api_key,
        api_cert,
        None,
        serialization.NoEncryption(),
    )
    _write(root, "keystore/app.p12", p12_bytes)

    # Additional certificate facts expected by tests/test_planes.py
    legacy_cert = _make_self_signed(
        rsa.generate_private_key(public_exponent=65537, key_size=1024),
        "legacy-portal.internal",
        days_before=-400,
        days_after=-30,
    )
    _write(root, "certs/legacy-portal.crt", legacy_cert.public_bytes(serialization.Encoding.PEM))

    ca_cert = _make_self_signed(
        rsa.generate_private_key(public_exponent=65537, key_size=4096),
        "internal-ca.internal",
    )
    _write(root, "certs/internal-ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM))

    ec_cert = _make_self_signed(
        ec.generate_private_key(ec.SECP256R1()),
        "ecdsa-p256.internal",
    )
    _write(root, "certs/ecdsa-p256.crt", ec_cert.public_bytes(serialization.Encoding.PEM))

    # Containers plane (Dockerfile + docker-save tar containing app/certs/api-gw.crt)
    _write(root, "Dockerfile", "FROM python:3.11-slim\nCOPY app/ /app/\n")
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltar:
        info = tarfile.TarInfo("app/certs/api-gw.crt")
        info.size = len(api_cert_pem)
        ltar.addfile(info, io.BytesIO(api_cert_pem))
    layer_bytes = layer_buf.getvalue()

    img_path = root / "image" / "app-image.tar"
    img_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(img_path, mode="w") as itar:
        manifest = json.dumps([{"Layers": ["layer.tar"]}]).encode("utf-8")
        m_info = tarfile.TarInfo("manifest.json")
        m_info.size = len(manifest)
        itar.addfile(m_info, io.BytesIO(manifest))
        l_info = tarfile.TarInfo("layer.tar")
        l_info.size = len(layer_bytes)
        itar.addfile(l_info, io.BytesIO(layer_bytes))

    return root


@pytest.fixture(autouse=True)
def _isolated_runtime(tmp_path, monkeypatch):
    monkeypatch.setenv("MOX_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("MOX_DB", str(tmp_path / "data" / "mox.db"))
    monkeypatch.delenv("PORT", raising=False)
    monkeypatch.delenv("MOX_HOSTED", raising=False)


@pytest.fixture(scope="session")
def demo_dir(tmp_path_factory):
    return _build_synthetic_target(tmp_path_factory.mktemp("fixture") / "sample_target")


@pytest.fixture()
def scan_demo(demo_dir):
    summary = scanner.scan(demo_dir)
    from mox import db
    conn = db.connect()
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE scan_id=?", (summary["scan_id"],))]
    conn.close()
    return summary, rows


def scan_files(tmp_path, files: dict):
    """Write {relpath: text} under tmp_path/src, scan it, return the finding rows."""
    from mox import db
    root = tmp_path / "src"
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    summary = scanner.scan(root)
    conn = db.connect()
    rows = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE scan_id=?", (summary["scan_id"],))]
    conn.close()
    return rows
