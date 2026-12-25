"""Compile a closed subset of Wazuh 4.x shared agent configuration."""
import re
from collections.abc import Mapping
from xml.etree import ElementTree as ET

from .errors import ConfigError, NotSupported
from .xml import digest

_SELECTORS = ("os", "name", "profile")
_SECTIONS = {
    "syscheck": ("disabled", "frequency", "scan_on_start", "skip_nfs", "directories",
                 "ignore", "windows_registry"),
    "sca": ("enabled", "scan_on_start", "interval", "skip_nfs", "policies"),
    "syscollector": ("disabled", "interval", "scan_on_start", "hardware", "os", "network",
                     "packages", "ports", "processes", "hotfixes"),
}
_DIRECTORY_FLAGS = ("check_all", "realtime", "whodata", "report_changes")
_FORMATS = ("syslog", "json", "eventchannel", "eventlog", "audit", "apache", "iis")


def _mapping(value, keys, field):
    if not isinstance(value, Mapping) or not value or set(value).difference(keys):
        raise ConfigError(f"Expected a non-empty mapping with supported keys for {field}")


def _items(value, field):
    if not isinstance(value, list) or not value:
        raise ConfigError(f"Expected a non-empty list for {field}")
    return value


def _text(value, field):
    if (not isinstance(value, str) or not value.strip()
            or re.search(r"[\x00-\x1f\x7f\ud800-\udfff\ufffe\uffff]", value)):
        raise ConfigError(f"Expected non-empty single-line text for {field}")
    return value


def _scalar(key, value):
    if key == "frequency":
        if type(value) is not int or not 1 <= value <= 2147483647:
            raise ConfigError("Expected positive integer seconds for syscheck frequency")
        return str(value)
    if key == "interval":
        if not re.fullmatch(r"[1-9][0-9]{0,8}[smhd]", _text(value, key)):
            raise ConfigError("Expected positive interval with s, m, h or d suffix")
        return value
    if type(value) is not bool:
        raise ConfigError(f"Expected a boolean for {key}")
    return "yes" if value else "no"


def _paths(parent, key, value):
    if key == "policies":
        parent = ET.SubElement(parent, "policies")
    for path in _items(value, key):
        attrs = {}
        if key == "directories" and isinstance(path, Mapping):
            _mapping(path, ("path", *_DIRECTORY_FLAGS), key)
            if path.get("realtime") and path.get("whodata"):
                raise ConfigError("Choose realtime or whodata for a directory, not both")
            attrs = {flag: _scalar(flag, path[flag]) for flag in _DIRECTORY_FLAGS if flag in path}
            path = path.get("path")
        tag = "policy" if key == "policies" else key
        ET.SubElement(parent, tag, attrs).text = _text(path, key)


def _localfiles(root, entries):
    for entry in _items(entries, "localfile"):
        _mapping(entry, ("location", "log_format", "query"), "localfile")
        fmt = entry.get("log_format")
        if fmt not in _FORMATS or ("query" in entry and fmt != "eventchannel"):
            raise ConfigError("Unsupported localfile log_format or query")
        node = ET.SubElement(root, "localfile")
        ET.SubElement(node, "location").text = _text(entry.get("location"), "location")
        ET.SubElement(node, "log_format").text = fmt
        if "query" in entry:
            ET.SubElement(node, "query").text = _text(entry["query"], "query")


def _block(policy):
    _mapping(policy, (*_SELECTORS, *_SECTIONS, "localfile"), "agent_config policy")
    attrs = {key: _text(policy[key], key) for key in _SELECTORS if key in policy}
    root = ET.Element("agent_config", attrs)
    for section, keys in _SECTIONS.items():
        if section not in policy:
            continue
        values = policy[section]
        _mapping(values, keys, section)
        if section == "syscollector":
            node = ET.SubElement(root, "wodle", name="syscollector")
        else:
            node = ET.SubElement(root, section)
        for key in keys:
            if key not in values:
                continue
            if key in ("directories", "ignore", "windows_registry", "policies"):
                _paths(node, key, values[key])
            else:
                ET.SubElement(node, key).text = _scalar(key, values[key])
    if "localfile" in policy:
        _localfiles(root, policy["localfile"])
    if not len(root):
        raise ConfigError("Each policy must contain at least one configuration section")
    ET.indent(root)
    return ET.tostring(root, encoding="unicode")


def compile_policy(policies, api_major=4):
    """Return complete agent.conf XML and its validated canonical digest."""
    if type(api_major) is not int or api_major != 4:
        raise NotSupported("Group policies require Wazuh 4.x")
    if isinstance(policies, Mapping):
        policies = [policies]
    xml = "\n".join(_block(policy) for policy in _items(policies, "policies")) + "\n"
    return xml, digest(xml)
