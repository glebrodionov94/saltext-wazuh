"""Salt loader entry point for Wazuh."""
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
try:
    __version__ = version("saltext.wazuh")
except PackageNotFoundError:
    __version__ = "0.1.0"
