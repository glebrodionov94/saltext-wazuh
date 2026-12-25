"""Read-only validation of local PEM certificates, without contacting Wazuh."""

from saltext.wazuh.utils import certificates

__virtualname__ = "wazuh_certificate"


def __virtual__():
    return __virtualname__


def validate(cert_path, hostname=None, key_path=None, ca_path=None, min_days=0):
    """Check lifetime, optional DNS/IP SAN, private key and explicitly trusted CA.

    Use absolute local paths. Inspect ``valid`` and ``errors`` in the result.
    Unrequested checks return None; no TLS connection is made.
    """
    return certificates.validate(cert_path, hostname, key_path, ca_path, min_days)
