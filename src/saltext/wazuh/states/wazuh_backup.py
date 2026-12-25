"""Local Manager XML states; never manage service lifecycle."""

import sys

from saltext.wazuh.utils import backup

__virtualname__ = "wazuh_backup"


def __virtual__():
    return __virtualname__ if sys.platform == "linux" else (False, "Linux only")


def snapshot(name, major):
    """Create an immutable snapshot or verify that the same bytes were saved."""
    return dict(backup.run("create", name, major, __opts__.get("test", False)), name=name)


def restored(
    name, major, expected_current_sha256=None, expected_backup_sha256=None, confirm_restore=False
):
    """Restore only the explicitly approved Manager configuration while stopped."""
    result = backup.run(
        "restore",
        name,
        major,
        __opts__.get("test", False),
        confirm_restore,
        expected_current_sha256,
        expected_backup_sha256,
    )
    return dict(result, name=name)
