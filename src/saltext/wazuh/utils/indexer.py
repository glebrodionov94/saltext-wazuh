"""Constrained, explicit Indexer configuration and Wazuh 5 content operations."""
import re
from collections.abc import Mapping
from uuid import UUID

from .errors import ConfigError, ProtocolError

_PREFIX = "/_plugins/_content_manager"
_SETTINGS = {"number_of_replicas", "refresh_interval"}


def index_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,254}", value):
        raise ConfigError("An exact, non-hidden index name is required")
    if value == "_all" or len(value.encode("utf-8")) > 255:
        raise ConfigError("Invalid index name")
    return value


def desired_settings(settings):
    if not isinstance(settings, Mapping) or not settings or set(settings) - _SETTINGS:
        raise ConfigError("Only number_of_replicas and refresh_interval may be managed")
    result = {}
    if "number_of_replicas" in settings:
        value = settings["number_of_replicas"]
        if type(value) is not int or not 1 <= value <= 10:
            raise ConfigError("number_of_replicas must be an integer in 1..10")
        result["number_of_replicas"] = str(value)
    if "refresh_interval" in settings:
        value = settings["refresh_interval"]
        if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,5}(ms|s|m)", value):
            raise ConfigError("refresh_interval must be a positive duration such as 5s")
        result["refresh_interval"] = value
    return result


def current_settings(api, name, keys):
    name = index_name(name)
    data = api.get(f"/{name}/_settings", params={"flat_settings": "true", "include_defaults": "true"})
    if set(data) != {name} or not isinstance(data[name], Mapping):
        raise ProtocolError("Index lookup must resolve to one concrete index of the exact name")
    node = data[name]
    values = node.get("settings", {})
    defaults = node.get("defaults", {})
    if not isinstance(values, Mapping) or not isinstance(defaults, Mapping):
        raise ProtocolError("Invalid index settings response")
    result = {}
    for key in keys:
        full_key = f"index.{key}"
        value = values.get(full_key, defaults.get(full_key))
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            raise ProtocolError("Requested index setting is missing")
        result[key] = str(value)
    return result


def permit_index(api, name):
    if index_name(name) not in api.profile.managed_indices:
        raise ConfigError("Index must be explicitly listed in the profile's managed_indices")


def set_settings(api, name, desired):
    permit_index(api, name)
    response = api.request("PUT", f"/{name}/_settings",
                           body={f"index.{key}": value for key, value in desired.items()})
    if response.get("acknowledged") is not True:
        raise ProtocolError("Indexer did not acknowledge the settings update")


def uuid_id(value):
    try:
        if not isinstance(value, str):
            raise ValueError
        parsed = UUID(value)
        if str(parsed) != value or parsed.version != 4:
            raise ValueError
    except (ValueError, AttributeError):
        raise ConfigError("Expected a canonical UUIDv4") from None
    return value


def content_resources(api, space="draft"):
    if space not in ("draft", "test", "custom"):
        raise ConfigError("Content space must be draft, test or custom")
    data = api.get(f"{_PREFIX}/policy/resources", params={"space": space})
    if data.get("status") != 200:
        raise ProtocolError("Content Manager did not report success")
    result = {}
    for phase, kinds in (("normalization", ("decoders", "filters", "kvdbs")),
                         ("detection", ("rules",))):
        section = data.get(phase)
        if not isinstance(section, Mapping):
            raise ProtocolError("Invalid Content Manager resources response")
        result[phase] = {}
        for kind in kinds:
            values = section.get(kind)
            if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
                raise ProtocolError("Invalid Content Manager resource identifiers")
            result[phase][kind] = values
    return result


def write_content(api, kind, resource, confirm, integration=None, identifier=None):
    if confirm is not True or not api.profile.allow_content_writes:
        raise ConfigError("Draft content writes require confirmation and allow_content_writes")
    if kind not in ("rules", "decoders"):
        raise ConfigError("Only draft rules and decoders are supported")
    if not isinstance(resource, dict) or not resource or set(resource) & {"id", "hash", "space"}:
        raise ConfigError("Supply the resource document without server-managed fields")
    if not isinstance(resource.get("metadata"), dict) or not resource["metadata"].get("title"):
        raise ConfigError("Resource metadata.title is required")
    if (integration is None) == (identifier is None):
        raise ConfigError("Specify exactly one integration (create) or identifier (update)")
    if identifier is None:
        response = api.request("POST", f"{_PREFIX}/{kind}", body={
            "integration": uuid_id(integration), "resource": resource,
        })
        expected = 201
    else:
        identifier = uuid_id(identifier)
        phase = "detection" if kind == "rules" else "normalization"
        if identifier not in content_resources(api, "draft")[phase][kind]:
            raise ConfigError("Resource is not present in the draft space")
        response = api.request("PUT", f"{_PREFIX}/{kind}/{identifier}", body={"resource": resource})
        expected = 200
    if response.get("status") != expected:
        raise ProtocolError("Content Manager returned an unexpected status; inspect draft resources")
    try:
        result_id = uuid_id(response.get("message"))
    except ConfigError:
        raise ProtocolError("Content Manager did not return a resource ID") from None
    if identifier is not None and result_id != identifier:
        raise ProtocolError("Content Manager returned a different resource ID")
    return {"id": result_id, "space": "draft", "kind": kind}
