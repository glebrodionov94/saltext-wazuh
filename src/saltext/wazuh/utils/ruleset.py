"""Wazuh 4.x local rule/decoder XML resources; never overwrite packaged files."""
import re

from .errors import ConfigError, ProtocolError
from .resources import require_major
from .xml import digest


def rule_path(kind, name):
    if kind not in ("rules", "decoders"):
        raise ConfigError("kind must be rules or decoders")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.xml", name):
        raise ConfigError("Expected a plain XML filename")
    return f"/{kind}/files/{name}", f"etc/{kind}"


def rule_digest(kind, xml):
    return digest(xml, ("group",) if kind == "rules" else ("decoder",))


def current_rule(api, kind, name):
    require_major(api, 4)
    _, directory = rule_path(kind, name)
    items = api.items(f"/{kind}/files", {"relative_dirname": directory, "filename": name})
    matches = [item for item in items if isinstance(item, dict) and
               item.get("filename", item.get("file")) == name and item.get("relative_dirname") == directory]
    if not matches:
        return None
    if len(matches) != 1:
        raise ProtocolError("Ambiguous user ruleset filename")
    return read_digest(api, kind, name)


def read_digest(api, kind, name):
    """Read an existing file directly: directory listings can lag a successful PUT."""
    require_major(api, 4)
    path, directory = rule_path(kind, name)
    xml = api.request("GET", path, params={"relative_dirname": directory, "raw": "true"}, raw=True)
    return rule_digest(kind, xml)


def write_rule(api, kind, name, xml, overwrite=False):
    require_major(api, 4)
    path, directory = rule_path(kind, name)
    rule_digest(kind, xml)
    api.request("PUT", path, params={"relative_dirname": directory,
                                    "overwrite": "true" if overwrite else "false"},
                binary=xml.encode("utf-8"))
