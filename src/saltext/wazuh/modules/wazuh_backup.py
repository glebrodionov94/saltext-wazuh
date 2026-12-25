"""Local snapshots of the Linux Wazuh Manager XML only."""

import sys

from saltext.wazuh.utils import backup

__virtualname__ = "wazuh_backup"


def __virtual__():
    return __virtualname__ if sys.platform == "linux" else (False, "Linux only")


def status(name, major):
    """Return SHA-256 of current bytes and a verified snapshot (null if absent)."""
    return backup.run("status", name, major)


def create(name, major, dry_run=False):
    """Create a named snapshot once; never replace it."""
    return backup.run("create", name, major, dry_run)


def restore(
    name,
    major,
    expected_current_sha256=None,
    expected_backup_sha256=None,
    confirm_restore=False,
    dry_run=False,
):
    """Restore a verified snapshot while the Manager is stopped. Never start or stop it."""
    return backup.run(
        "restore",
        name,
        major,
        dry_run,
        confirm_restore,
        expected_current_sha256,
        expected_backup_sha256,
    )
