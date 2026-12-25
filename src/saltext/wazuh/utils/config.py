"""Strict, named profiles resolved from the local Salt configuration."""
from collections.abc import Mapping
from dataclasses import dataclass, field
from math import isfinite
from urllib.parse import urlsplit

from .errors import ConfigError


@dataclass(frozen=True)
class Profile:
    url: str
    username: str
    password: str = field(repr=False)
    verify: str | bool = True
    timeout: tuple[float, float] = (5.0, 30.0)
    retries: int = 2
    page_size: int = 500
    max_items: int = 100000
    max_pages: int = 1000
    api_major: int = 4
    cert: tuple[str, str] | None = field(default=None, repr=False)
    trust_env: bool = False
    managed_indices: tuple[str, ...] = ()
    allow_content_writes: bool = False


def _integer(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be an integer in {minimum}..{maximum}")
    return value


def resolve_sdb(uri, resolver):
    """Resolve an explicit SDB URI, rejecting the unresolved URI fallback."""
    if not isinstance(uri, str) or not uri.startswith("sdb://"):
        raise ConfigError("A valid sdb:// credential reference is required")
    if resolver is None:
        raise ConfigError("SDB resolver is unavailable")
    try:
        value = resolver(uri)
    except Exception:
        raise ConfigError("Unable to resolve Wazuh credential") from None
    if not isinstance(value, str) or not value or value.startswith("sdb://"):
        raise ConfigError("SDB credential could not be resolved")
    return value


def load_profile(config, profile="default", service="manager", resolver=None):
    """Resolve sdb:// secrets using Salt's local SDB resolver, never interpolate URLs."""
    if not isinstance(config, Mapping):
        raise ConfigError("wazuh configuration must be a mapping")
    if service not in ("manager", "indexer"):
        raise ConfigError("Unknown Wazuh service")
    profiles = config.get("profiles", {})
    if not isinstance(profiles, Mapping) or not isinstance(profile, str):
        raise ConfigError("Invalid Wazuh profiles")
    selected = profiles.get(profile)
    if not isinstance(selected, Mapping):
        raise ConfigError("Wazuh profile not found")
    options = selected.get(service)
    if not isinstance(options, Mapping):
        raise ConfigError("Wazuh service configuration not found")

    def secret(key):
        value = options.get(key)
        if isinstance(value, str) and value.startswith("sdb://"):
            value = resolve_sdb(value, resolver)
        if not isinstance(value, str) or not value:
            raise ConfigError(f"{key} must be a nonempty string")
        return value

    url = options.get("url")
    if not isinstance(url, str) or any(c.isspace() for c in url):
        raise ConfigError("url must be an HTTPS origin")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ConfigError("Invalid Wazuh URL") from None
    if (
        parts.scheme != "https" or not parts.hostname or parts.username is not None
        or parts.password is not None or parts.query or parts.fragment
        or parts.path not in ("", "/") or (port is not None and not 1 <= port <= 65535)
    ):
        raise ConfigError("url must be an HTTPS origin without credentials or path")
    verify = options.get("ca_bundle", True)
    if verify is not True and (not isinstance(verify, str) or not verify):
        raise ConfigError("TLS verification is mandatory; set ca_bundle to a trusted CA file")
    if options.get("verify", True) is not True:
        raise ConfigError("Disabling TLS verification is not supported")
    timeout = []
    for key, default in (("connect_timeout", 5), ("read_timeout", 30)):
        value = options.get(key, default)
        if type(value) not in (int, float) or not isfinite(value) or not 0 < value <= 300:
            raise ConfigError(f"{key} must be a number in (0, 300]")
        timeout.append(float(value))
    cert = options.get("client_cert")
    key = options.get("client_key")
    if (cert is not None or key is not None) and not (
        isinstance(cert, str) and cert and isinstance(key, str) and key
    ):
        raise ConfigError("client_cert and client_key must both be provided")
    trust_env = options.get("trust_env", False)
    if type(trust_env) is not bool:
        raise ConfigError("trust_env must be boolean")
    major = options.get("api_major", 4)
    if type(major) is not int or major not in (4, 5):
        raise ConfigError("api_major must be 4 or 5")
    managed_indices = options.get("managed_indices", [])
    if not isinstance(managed_indices, (list, tuple)) or not all(
        isinstance(index, str) and index for index in managed_indices
    ):
        raise ConfigError("managed_indices must be a list of concrete index names")
    content_writes = options.get("allow_content_writes", False)
    if type(content_writes) is not bool:
        raise ConfigError("allow_content_writes must be boolean")
    return Profile(
        url=url.rstrip("/"),
        username=secret("username"),
        password=secret("password"),
        verify=verify,
        timeout=tuple(timeout),
        retries=_integer(options.get("retries", 2), "retries", 0, 5),
        page_size=_integer(options.get("page_size", 500), "page_size", 1, 1000),
        max_items=_integer(options.get("max_items", 100000), "max_items", 1, 1000000),
        max_pages=_integer(options.get("max_pages", 1000), "max_pages", 1, 10000),
        api_major=major,
        cert=(cert, key) if cert else None,
        trust_env=trust_env,
        managed_indices=tuple(managed_indices),
        allow_content_writes=content_writes,
    )
