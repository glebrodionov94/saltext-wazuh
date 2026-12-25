"""Manage Wazuh 5.x enrollment tokens without returning secrets by default."""
import os
import re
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


def create(address, output_file, ttl="1h", max_uses=1, description="Salt enrollment", profile="default", port=None):
    """Mint a token and write it once to a new mode-0600 file on a trusted POSIX controller.

    Optional port overrides the manager listener port embedded in the token.
    The output path must not exist and its parent must be controlled by the operator.
    The token is not returned through the Salt job cache. Back up or revoke it if needed.
    """
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise ConfigError("Listener port must be an integer from 1 to 65535")
    if os.name != "posix":
        raise ConfigError("Token output files are supported on POSIX controllers only")
    if not isinstance(address, str) or not address or len(address) > 253:
        raise ConfigError("Invalid token address")
    if not isinstance(ttl, str) or not re.fullmatch(r"[1-9][0-9]{0,8}[dhms]?", ttl):
        raise ConfigError("Provide a positive token TTL in seconds or d/h/m/s")
    units = {"d": 86400, "h": 3600, "m": 60, "s": 1}
    seconds = int(ttl[:-1]) * units[ttl[-1]] if ttl[-1] in units else int(ttl)
    if seconds > 30 * 86400:
        raise ConfigError("Token TTL must not exceed 30 days")
    if type(max_uses) is not int or not 1 <= max_uses <= 100000:
        raise ConfigError("Provide a positive bounded max_uses")
    if not isinstance(output_file, str) or not Path(output_file).is_absolute():
        raise ConfigError("Token output path must be absolute")
    try:
        parent = Path(output_file).parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise ConfigError("Token directory must be owned by the Salt process and not group/world writable")
        fd = os.open(output_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        raise ConfigError("Cannot create token output file; it must not exist") from None
    attempted = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            with client(__salt__, profile) as api:
                require_major(api, 5)
                attempted = True
                data = api.request("POST", "/agents/enrollment-tokens", body={
                    "address": address, "ttl": ttl, "max_uses": max_uses,
                    "description": description,
                    **({"port": port} if port is not None else {}),
                })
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
        if attempted:
            raise ProtocolError("Token may have been minted; inspect token metadata and revoke if needed") from None
        raise


def revoke(identifier, confirm=False, profile="default"):
    """Revoke one enrollment token explicitly."""
    if confirm is not True:
        raise ConfigError("Token revocation requires confirm=True")
    with client(__salt__, profile) as api:
        require_major(api, 5)
        return api.request("DELETE", f"/agents/enrollment-tokens/{segment(identifier)}")
