"""Bounded local X.509 checks. Never return paths, identities or backend errors."""

import ipaddress
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

_LIMIT = 1024 * 1024


def _read(path):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError
    with open(path, "rb", opener=lambda name, mode: os.open(name, mode | flags)) as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > _LIMIT:
            raise ValueError
        data = f.read(_LIMIT + 1)
    if not data or len(data) > _LIMIT:
        raise ValueError
    return data.strip()


def _pem(path, labels):
    data = _read(path)
    if data.count(b"-----BEGIN ") != 1 or data.count(b"-----END ") != 1:
        raise ValueError
    for label in labels:
        if data.startswith(b"-----BEGIN " + label + b"-----") and data.endswith(
            b"-----END " + label + b"-----"
        ):
            return data
    raise ValueError


def _certificate(x509, path):
    return x509.load_pem_x509_certificate(_pem(path, (b"CERTIFICATE",)))


def _key_matches(cert, path):
    from cryptography.hazmat.primitives import serialization

    data = _pem(path, (b"PRIVATE KEY", b"RSA PRIVATE KEY", b"EC PRIVATE KEY", b"DSA PRIVATE KEY"))
    key = serialization.load_pem_private_key(data, password=None)
    fmt = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return key.public_key().public_bytes(*fmt) == cert.public_key().public_bytes(*fmt)


def _verify_ca(x509, cert, path, now):
    from OpenSSL import crypto

    root = _certificate(x509, path)
    constraints = root.extensions.get_extension_for_class(x509.BasicConstraints).value
    if not constraints.ca or root == cert or root.subject != root.issuer:
        return False
    # Fresh store: only the supplied anchor, no OS trust or network lookups.
    store = crypto.X509Store()
    store.set_time(now)
    store.add_cert(crypto.X509.from_cryptography(root))
    crypto.X509StoreContext(store, crypto.X509.from_cryptography(cert)).verify_certificate()
    return True


def _path_ok(path):
    return (
        isinstance(path, str)
        and 0 < len(path) <= 4096
        and path.isprintable()
        and path[:2].replace("\\", "/") != "//"
        and Path(path).is_absolute()
        and ".." not in Path(path).parts
    )


def _identity(name):
    if name is None:
        return None
    if not isinstance(name, str) or not name.isascii() or not 1 <= len(name) <= 253 or "%" in name:
        raise ValueError
    try:
        return ipaddress.ip_address(name)
    except ValueError:
        labels = name.lower().split(".")
        if all(label.isdigit() for label in labels) or not all(
            re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
        ):
            raise ValueError from None
        return name.lower()


def _matches(x509, cert, expected):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    if not isinstance(expected, str):
        return expected in san.get_values_for_type(x509.IPAddress)
    names = {name.lower() for name in san.get_values_for_type(x509.DNSName) if name.isascii()}
    # Only a complete left-most wildcard label, with at least two suffix labels.
    return expected in names or (
        expected.count(".") >= 2 and "*." + expected.split(".", 1)[1] in names
    )


def validate(cert_path, hostname=None, key_path=None, ca_path=None, min_days=0):
    if (
        type(min_days) is not int
        or not 0 <= min_days <= 36500
        or not _path_ok(cert_path)
        or any(p is not None and not _path_ok(p) for p in (key_path, ca_path))
    ):
        return {"valid": False, "errors": ["invalid_input"]}
    try:
        expected = _identity(hostname)
    except ValueError:
        return {"valid": False, "errors": ["invalid_input"]}
    try:
        from cryptography import x509

        if not hasattr(x509.Certificate, "not_valid_after_utc"):
            raise ImportError
    except Exception:
        return {"valid": False, "errors": ["backend_unavailable"]}
    try:
        cert = _certificate(x509, cert_path)
        start = cert.not_valid_before_utc
        end = cert.not_valid_after_utc
        match = _matches(x509, cert, expected) if expected is not None else None
    except Exception:
        return {"valid": False, "errors": ["invalid_certificate"]}
    now = datetime.now(timezone.utc)
    errors = []
    if now < start:
        errors.append("not_yet_valid")
    if now >= end:
        errors.append("expired")
    elif end - now < timedelta(days=min_days):
        errors.append("expires_soon")
    if match is False:
        errors.append("san_mismatch")
    key_match = ca_verified = None
    if key_path is not None:
        try:
            key_match = _key_matches(cert, key_path)
        except Exception:
            key_match = False
            errors.append("invalid_key")
        else:
            if not key_match:
                errors.append("key_mismatch")
    if ca_path is not None:
        try:
            ca_verified = _verify_ca(x509, cert, ca_path, now)
        except ImportError:
            ca_verified = False
            errors.append("backend_unavailable")
        except Exception:
            ca_verified = False
        if not ca_verified and "backend_unavailable" not in errors:
            errors.append("ca_verification_failed")
    return {
        "valid": not errors,
        "errors": errors,
        "not_before": start.isoformat(),
        "not_after": end.isoformat(),
        "days_remaining": (end - now).days,
        "san_match": match,
        "key_match": key_match,
        "ca_verified": ca_verified,
    }
