"""Read bounded trusted Salt fileserver content; never return it in state output."""
from .errors import ConfigError


def read_source(salt, source, saltenv="base"):
    if not isinstance(source, str) or not source.startswith("salt://"):
        raise ConfigError("Configuration source must be a salt:// URL")
    path = salt["cp.cache_file"](source, saltenv=saltenv)
    if not path:
        raise ConfigError("Unable to cache configuration source")
    try:
        with open(path, "rb") as handle:
            data = handle.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ConfigError("Source exceeds 2 MiB")
        return data.decode("utf-8")
    except (OSError, UnicodeError):
        raise ConfigError("Unable to read UTF-8 configuration source") from None
