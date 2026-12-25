"""Local certificate checks against ephemeral files only."""

import ipaddress
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory

import pytest

from saltext.wazuh.modules import wazuh_certificate as module
from saltext.wazuh.utils import certificates


@pytest.fixture
def pki():
    pytest.importorskip("cryptography", minversion="42")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    now = datetime.now(timezone.utc).replace(microsecond=0)
    pem = serialization.Encoding.PEM
    root = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "private-root")])
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "cn.example")])
    key = ec.generate_private_key(ec.SECP256R1())
    issuer = ec.generate_private_key(ec.SECP256R1())
    with TemporaryDirectory() as tmp:

        def save(name, data):
            path = Path(tmp, name)
            path.write_bytes(data)
            return str(path)

        def issue(name="node", start=-1, end=20, ca=False, signer=issuer, san=True):
            builder = (
                x509.CertificateBuilder()
                .subject_name(root if ca else subject)
                .issuer_name(root)
                .public_key((signer if ca else key).public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now + timedelta(days=start))
                .not_valid_after(now + timedelta(days=end))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            )
            if san and not ca:
                builder = builder.add_extension(
                    x509.SubjectAlternativeName(
                        [
                            x509.DNSName("node.example"),
                            x509.DNSName("*.nodes.example"),
                            x509.DNSName("192.0.2.2"),
                            x509.IPAddress(ipaddress.ip_address("192.0.2.1")),
                            x509.IPAddress(ipaddress.ip_address("2001:db8::1")),
                        ]
                    ),
                    critical=False,
                )
            return save(name, builder.sign(signer, hashes.SHA256()).public_bytes(pem))

        def private(name, k):
            return save(
                name,
                k.private_bytes(
                    pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                ),
            )

        yield issue, private("key", key), private("other", issuer), key, save


def test_local_lifetime(pki):
    issue, *_ = pki
    assert module.__virtual__() == "wazuh_certificate"
    result = module.validate(issue(), min_days=10)
    assert result["valid"] is True and result["errors"] == []
    assert result["days_remaining"] in (19, 20)
    assert datetime.fromisoformat(result["not_before"]) < datetime.now(timezone.utc)
    assert datetime.fromisoformat(result["not_after"]) > datetime.now(timezone.utc)
    for field in ("san_match", "key_match", "ca_verified"):
        assert result[field] is None


@pytest.mark.parametrize(
    "start,end,error", [(-4, -1, "expired"), (1, 12, "not_yet_valid"), (-1, 2, "expires_soon")]
)
def test_time_failures(pki, start, end, error):
    issue, *_ = pki
    result = module.validate(issue(start=start, end=end), min_days=5)
    assert result["valid"] is False and result["errors"] == [error]


@pytest.mark.parametrize(
    "options",
    [
        {"cert_path": 1},
        {"cert_path": None},
        {"cert_path": "salt://secret"},
        {"cert_path": "/bad" + chr(0) + "name"},
        {"cert_path": "/dir/../key"},
        {"cert_path": "relative"},
        {"min_days": True},
        {"min_days": "2"},
        {"min_days": -1},
        {"min_days": 36501},
        {"min_days": 0.1},
        {"key_path": False},
        {"ca_path": ""},
        {"ca_path": [1]},
        {"hostname": ""},
        {"hostname": "*.example"},
        {"hostname": "node.example:9200"},
        {"hostname": "fe80::1%lo"},
        {"hostname": "127.0.0.999"},
        {"hostname": "node..example"},
        {"hostname": "node.example" + chr(10)},
        {"hostname": "-node.example"},
        {"hostname": 7},
    ],
)
def test_invalid_input_before_io(options):
    options.setdefault("cert_path", str(Path.cwd() / "not-read.pem"))
    assert module.validate(**options) == {"valid": False, "errors": ["invalid_input"]}


@pytest.mark.parametrize("path", [r"/\server\share\cert.pem", r"\/server/share/cert.pem"])
def test_mixed_unc_rejected_before_io(monkeypatch, path):
    monkeypatch.setattr(certificates, "Path", PureWindowsPath)
    monkeypatch.setattr(certificates, "_read", lambda _: pytest.fail("unexpected filesystem read"))
    assert module.validate(path) == {"valid": False, "errors": ["invalid_input"]}


def test_backend_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography", None)
    assert module.validate(str(Path.cwd() / "not-read.pem")) == {"valid": False, "errors": ["backend_unavailable"]}


def test_invalid_files_redacted(pki):
    issue, _, _, _, save = pki
    path = Path(issue())
    link = path.with_name("link")
    link.symlink_to(path)
    for invalid in [
        str(link),
        str(path.parent),
        str(path.with_name("nonexistent")),
        save("bad", b"sensitive"),
        save("huge", b" " * (1024 * 1024) + path.read_bytes()),
        save("multiple", path.read_bytes() * 2),
    ]:
        assert module.validate(invalid) == {"valid": False, "errors": ["invalid_certificate"]}


@pytest.mark.parametrize(
    "hostname,match",
    [
        ("NODE.Example", True),
        ("one.nodes.example", True),
        ("two.one.nodes.example", False),
        ("nodes.example", False),
        ("cn.example", False),
        ("192.0.2.1", True),
        ("192.0.2.2", False),
        ("2001:0db8::1", True),
        ("2001:db8::2", False),
    ],
)
def test_san(pki, hostname, match):
    issue, *_ = pki
    result = module.validate(issue(), hostname=hostname)
    assert result["valid"] is result["san_match"] is match
    assert result["errors"] == ([] if match else ["san_mismatch"])
    assert hostname not in str(result) and "cn.example" not in str(result)


def test_no_cn_fallback(pki):
    issue, *_ = pki
    result = module.validate(issue(san=False), hostname="cn.example")
    assert result["valid"] is False and result["errors"] == ["san_mismatch"]


def test_private_key_match_and_sanitized_output(pki):
    issue, key_path, wrong_path, _, save = pki
    cert = issue()
    result = module.validate(cert, key_path=key_path)
    assert result["valid"] is result["key_match"] is True
    assert set(result) == {
        "valid",
        "errors",
        "not_before",
        "not_after",
        "days_remaining",
        "san_match",
        "key_match",
        "ca_verified",
    }
    key = Path(key_path).read_bytes()
    for path, error in [
        (wrong_path, "key_mismatch"),
        (save("broken", b"sensitive data"), "invalid_key"),
        (save("duplicate", key + key), "invalid_key"),
        (save("trailing", key + b"sensitive data"), "invalid_key"),
    ]:
        result = module.validate(cert, key_path=path)
        assert result["valid"] is result["key_match"] is False
        assert result["errors"] == [error]
        for secret in (path, cert, "PRIVATE KEY", "sensitive", "example", "private-root"):
            assert secret not in str(result)


def test_ca_validation(pki):
    pytest.importorskip("OpenSSL.crypto")
    issue, key_path, _, other, save = pki
    cert = issue()
    root = issue("root", ca=True)
    result = module.validate(cert, hostname="node.example", key_path=key_path, ca_path=root)
    assert result["valid"] is result["key_match"] is result["ca_verified"] is True
    for ca in [
        cert,
        save("malformed", b"sensitive"),
        issue("wrong", ca=True, signer=other),
        issue("expired", start=-5, end=-1, ca=True),
    ]:
        result = module.validate(cert, ca_path=ca)
        assert result["valid"] is result["ca_verified"] is False
        assert result["errors"] == ["ca_verification_failed"]
        assert ca not in str(result)
    assert module.validate(root, ca_path=root)["valid"] is False


def test_missing_ca_backend_fails_closed(pki, monkeypatch):
    issue, *_ = pki
    monkeypatch.setitem(sys.modules, "OpenSSL", None)
    result = module.validate(issue(), ca_path=issue("root", ca=True))
    assert result["valid"] is result["ca_verified"] is False
    assert result["errors"] == ["backend_unavailable"]


def test_rsa_key_formats_and_read_only(pki):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    _, _, _, _, save = pki
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "node")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .serial_number(x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    cert_data = cert.public_bytes(pem)
    cert_path = save("rsa.pem", cert_data)
    key_data = key.private_bytes(
        pem, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )
    key_path = save("rsa-key.pem", key_data)
    assert module.validate(cert_path, key_path=key_path)["valid"] is True
    assert Path(cert_path).read_bytes() == cert_data
    assert Path(key_path).read_bytes() == key_data
    encrypted = key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"temporary")
    )
    result = module.validate(
        cert_path, hostname="node", min_days=3, key_path=save("encrypted.pem", encrypted)
    )
    assert result["valid"] is False
    assert result["errors"] == ["expires_soon", "san_mismatch", "invalid_key"]
