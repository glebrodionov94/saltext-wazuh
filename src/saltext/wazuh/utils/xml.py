"""Safe comparison of shared agent configuration without exposing its content."""
import hashlib
from xml.etree import ElementTree as ET

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException

from .errors import ConfigError


def normalized(value):
    if not isinstance(value, str) or len(value.encode("utf-8")) > 2 * 1024 * 1024:
        raise ConfigError("Configuration must be UTF-8 XML under 2 MiB")
    try:
        root = fromstring("<saltext-root>" + value + "</saltext-root>",
                          forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (ET.ParseError, DefusedXmlException):
        raise ConfigError("Invalid shared agent XML") from None
    if not len(root) or any(child.tag != "agent_config" for child in root):
        raise ConfigError("Expected one or more agent_config elements")
    for node in root.iter():
        if node.text is not None and not node.text.strip() and len(node):
            node.text = None
        if node.tail is not None and not node.tail.strip():
            node.tail = None
    return ET.canonicalize(ET.tostring(root, encoding="unicode"))


def digest(value):
    return hashlib.sha256(normalized(value).encode("utf-8")).hexdigest()
