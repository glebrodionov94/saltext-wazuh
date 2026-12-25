"""Emit changes in Indexer health; suppress repeated identical events."""
__virtualname__ = "wazuh_health"


def __virtual__():
    return __virtualname__


def validate(config):
    """Validate Salt beacon list-of-dictionaries configuration."""
    if not isinstance(config, list) or not all(isinstance(x, dict) for x in config):
        return False, "Configuration must be a list of dictionaries"
    options = {}
    for item in config:
        options.update(item)
    profile = options.get("profile", "default")
    if not isinstance(profile, str) or not profile:
        return False, "profile must be a nonempty string"
    return True, "Valid beacon configuration"


def beacon(config):
    """Return one event on status transitions (green/yellow/red/unreachable)."""
    ok, _ = validate(config)
    if not ok:
        return []
    options = {}
    for item in config:
        options.update(item)
    profile = options.get("profile", "default")
    try:
        data = __salt__["wazuh_indexer.health"](profile=profile)
        status = data.get("status", "unknown")
        if status not in ("green", "yellow", "red"):
            status = "unknown"
    except Exception:
        status = "unreachable"
    key = f"saltext.wazuh.health.{profile}"
    previous = __context__.get(key)
    __context__[key] = status
    if previous == status:
        return []
    return [{"tag": "indexer", "profile": profile, "previous": previous, "status": status}]
