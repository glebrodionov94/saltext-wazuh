"""Manage Wazuh 5.x enrollment tokens without returning secrets by default."""
import os
from pathlib import Path

from saltext.wazuh.utils.client import segment
from saltext.wazuh.utils.errors import ConfigError, ProtocolError
from saltext.wazuh.utils.resources import require_major
from saltext.wazuh.utils.salt import client

__virtualname__ = "wazuh_token"
__func_alias__ = {"list_": "list"}


def __virtual__():
    return __virtualname__


def list_(profile="default"):
    """List token metadata (never includes the enrollment credential)."""
    with client(__salt__, profile) as api:
        require_major(api, 5)
        return api.items("/agents/enrollment-tokens", id_key="id")


def create(address, output_file, ttl="1h", max_uses=1, description="Salt enrollment", profile="default"):
    """Mint a token and write it once to a new mode-0600 file on a trusted POSIX controller.

    The output path must not exist and its parent must be controlled by the operator.
    The token is not returned through the Salt job cache. Back up or revoke it if needed.
    """
    if os.name != "posix":
        raise ConfigError("Token output files are supported on POSIX controllers only")
    if not isinstance(address, str) or not address or len(address) > 253:
        raise ConfigError("Invalid token address")
    if not isinstance(ttl, str) or not ttl:
        raise ConfigError("Provide a bounded token TTL")
    if type(max_uses) is not int or not 1 <= max_uses <= 100000:
        raise ConfigError("Provide a positive bounded max_uses")
    if not isinstance(output_file, str) or not Path(output_file).is_absolute():
        raise ConfigError("Token output path must be absolute")
    try:
        fd = os.open(output_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        raise ConfigError("Cannot create token output file; it must not exist") from None
    minted = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            with client(__salt__, profile) as api:
                require_major(api, 5)
                data = api.request("POST", "/agents/enrollment-tokens", body={
                    "address": address, "ttl": ttl, "max_uses": max_uses,
                    "description": description,
                })
                minted = True
            if not isinstance(data, dict) or not isinstance(data.get("token"), str) or not data["token"]:
                raise ProtocolError("Token response lacks credential")
            handle.write(data["token"] + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return {key: data[key] for key in ("id", "address", "expires") if key in data}
    except Exception:
        try:
            os.unlink(output_file)
        except OSError:
            pass
        if minted:
            raise ProtocolError("Token may have been minted; inspect token metadata and revoke if needed") from None
        raise


def revoke(identifier, confirm=False, profile="default"):
    """Revoke one enrollment token explicitly."""
    if confirm is not True:
        raise ConfigError("Token revocation requires confirm=True")
    with client(__salt__, profile) as api:
        require_major(api, 5)
        return api.request("DELETE", f"/agents/enrollment-tokens/{segment(identifier)}")
