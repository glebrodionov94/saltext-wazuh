"""Local, bounded, byte-preserving Manager configuration snapshots."""

import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

_ROOT = Path("/")
_OWNER = 0
_PATHS = {4: "var/ossec/etc/ossec.conf", 5: "etc/wazuh-manager/wazuh-manager.conf"}
_LIMIT = 2 * 1024 * 1024
_COUNT = 32
_HEADER = 65  # SHA-256 hex + LF


class _Reject(Exception):
    """Only constant, public messages may be used here."""


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _xml(data, major):
    root = "ossec_config" if major == 4 else "wazuh_config"
    try:
        doc = fromstring("<doc>" + data.decode("utf-8") + "</doc>", forbid_dtd=True)
    except (UnicodeError, ParseError, DefusedXmlException):
        raise _Reject("Invalid Manager XML") from None
    if (
        not len(doc)
        or (doc.text or "").strip()
        or any(node.tag != root or (node.tail or "").strip() for node in doc)
    ):
        raise _Reject("Unexpected Manager XML root")


def _directory(path):
    current = _ROOT
    for part in path.relative_to(_ROOT).parts:
        current /= part
        meta = current.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != _OWNER or meta.st_mode & 0o022:
            raise _Reject("Unsafe directory in Manager or backup path")


def _config_directory(path, major):
    # Debian vendor packages grant the service access to this ONE directory.
    # Never extend this exception to backup storage, staging or ancestors.
    _directory(path.parent)
    meta = path.lstat()
    if stat.S_ISDIR(meta.st_mode) and meta.st_uid == _OWNER and not meta.st_mode & 0o022:
        return
    if path != (_ROOT / _PATHS[major]).parent or not stat.S_ISDIR(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o770:
        raise _Reject("Unsafe Manager directory")
    import grp
    import pwd

    account = "wazuh" if major == 4 else "wazuh-manager"
    expected_uid = pwd.getpwnam(account).pw_uid if major == 4 else _OWNER
    exe = _ROOT / ("var/ossec/bin/wazuh-analysisd" if major == 4 else "var/wazuh-manager/bin/wazuh-manager-conf")
    _directory(exe.parent)
    tool = exe.lstat()
    if (meta.st_uid != expected_uid or meta.st_gid != grp.getgrnam(account).gr_gid
            or (_ROOT / _PATHS[major]).lstat().st_gid != meta.st_gid
            or not stat.S_ISREG(tool.st_mode) or tool.st_uid != _OWNER
            or tool.st_mode & 0o022 or not tool.st_mode & 0o100):
        raise _Reject("Unexpected Manager package permissions")


@contextmanager
def _locked(parent, major):
    import fcntl

    _config_directory(parent, major)
    fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def _identity(meta, *, moved=False):
    return (
        meta.st_dev,
        meta.st_ino,
        # Exchange changes ctime on both pinned inodes, not mtime.
        meta.st_mtime_ns if moved else meta.st_ctime_ns,
        meta.st_size,
        meta.st_uid,
        meta.st_gid,
        meta.st_mode,
    )


@contextmanager
def _reading(path, *, saved=False):
    meta = path.lstat()
    mode = stat.S_IMODE(meta.st_mode)
    limit = _LIMIT + (_HEADER if saved else 0)
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid != _OWNER
        or meta.st_nlink != 1
        or meta.st_size > limit
        or (mode != 0o600 if saved else mode not in (0o600, 0o640, 0o660))
    ):
        raise _Reject("Unsafe or oversized Manager file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if _identity(os.fstat(fd)) != _identity(meta):
            raise _Reject("File changed before read")
        data = stream.read(limit + 1)
        if len(data) != meta.st_size or _identity(os.fstat(fd)) != _identity(meta):
            raise _Reject("File changed during read")
        yield data, meta


def _read(path, *, saved=False):
    with _reading(path, saved=saved) as value:
        return value


def _snapshot(target, major):
    _directory(target.parent.parent)
    try:
        store = target.parent.lstat()
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISDIR(store.st_mode)
        or store.st_uid != _OWNER
        or stat.S_IMODE(store.st_mode) != 0o700
    ):
        raise _Reject("Unsafe backup directory")
    try:
        packed, _ = _read(target, saved=True)
    except FileNotFoundError:
        return None
    data = packed[_HEADER:]
    if packed[:_HEADER] != _digest(data).encode() + b"\n":
        raise _Reject("Backup checksum mismatch")
    _xml(data, major)
    return data


def _sync(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _create(path, target, major, current, meta, saved, dry_run):
    _xml(current, major)
    if saved is not None:
        if current != saved:
            raise _Reject("Immutable snapshot differs; use another name")
        return _result(True, "Snapshot already matches")
    store = target.parent
    if store.exists():
        with os.scandir(store) as entries:
            if any(i >= _COUNT for i, _ in enumerate(entries, 1)):
                raise _Reject("Backup directory is full")
    changes = {"backup_sha256": _digest(current)}
    if dry_run:
        return _result(None, "Would create Manager snapshot", changes)
    if not store.exists():
        store.mkdir(mode=0o700)
        _sync(store.parent)
    packed = _digest(current).encode() + b"\n" + current
    # Publish a complete file without overwriting even a racing destination.
    with tempfile.NamedTemporaryFile(dir=store) as tmp:
        tmp.write(packed)
        tmp.flush()
        os.fchmod(tmp.fileno(), 0o600)
        os.fsync(tmp.fileno())
        _unchanged(path, current, meta)
        os.link(tmp.name, target, follow_symlinks=False)
    _sync(store)
    if _snapshot(target, major) != current:
        raise _Reject("Snapshot publication could not be verified")
    return _result(True, "Created Manager snapshot", changes)


def _unchanged(path, expected, meta):
    data, now = _read(path)
    if data != expected or _identity(now) != _identity(meta):
        raise _Reject("Configuration changed during operation")


def _result(result, comment, changes=None):
    return {"result": result, "comment": comment, "changes": changes or {}}


def _stopped():
    try:
        info = subprocess.run(
            [
                "/usr/bin/systemctl",
                "show",
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "MainPID",
                "wazuh-manager.service",
            ],
            check=True,
            text=True,
            timeout=10,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        raise _Reject("Unable to verify Manager service state") from None
    # A masked unit without a service object has no MainPID property.
    fields = info.stdout.splitlines()
    if "MainPID=0" in fields:
        fields.remove("MainPID=0")
    if sorted(fields) != ["ActiveState=inactive", "LoadState=masked", "SubState=dead"]:
        raise _Reject("Restore requires a masked, stopped Manager service")


def _validate(candidate, major):
    if major == 4:
        commands = [
            ["/var/ossec/bin/wazuh-" + tool, "-t", "-c", str(candidate)]
            for tool in ("remoted", "analysisd")
        ]
    else:
        commands = [
            [
                "/var/wazuh-manager/bin/wazuh-manager-conf",
                "--skip-file-checks",
                "validate",
                "-f",
                str(candidate),
            ]
        ]
    for args in commands:
        try:
            subprocess.run(
                args,
                check=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            raise _Reject("Manager native validation failed") from None


def _exchange(candidate, name, parent_fd):
    """Atomically publish and capture the actual destination, or change neither."""
    import ctypes

    try:
        rename = ctypes.CDLL(None).renameat2
    except (AttributeError, OSError):
        raise _Reject("Atomic Manager file exchange unavailable") from None
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    at_fdcwd, rename_exchange = -100, 2  # Linux AT_FDCWD and RENAME_EXCHANGE
    if rename(at_fdcwd, os.fsencode(candidate), parent_fd, os.fsencode(name), rename_exchange):
        raise _Reject("Atomic Manager file exchange failed")


def _verify_moved(path, expected, before):
    data, after = _read(path)
    if data != expected or _identity(after, moved=True) != _identity(before, moved=True):
        raise _Reject("Exchanged file mismatch")
    return _identity(after)


def _restore(
    path,
    target,
    major,
    current,
    meta,
    saved,
    dry_run,
    parent_fd,
    confirm_restore,
    expected_current_sha256,
    expected_backup_sha256,
):
    """Report approved digests for a plan or completed exchange, not observed conflict data.

    Failure with changes means publication occurred. Leave an unverified displaced
    entry in the private recovery directory for inspection, never auto-rollback.
    """
    if confirm_restore is not True or not all(
        isinstance(s, str) and re.fullmatch("[0-9a-f]{64}", s)
        for s in (expected_current_sha256, expected_backup_sha256)
    ):
        raise _Reject("Restore requires explicit confirmation and both expected SHA-256 values")
    if saved is None or _digest(saved) != expected_backup_sha256:
        raise _Reject("Missing backup or unexpected backup digest")
    if saved == current:
        return _result(True, "Manager configuration already restored")
    if _digest(current) != expected_current_sha256:
        raise _Reject("Unexpected current configuration digest")
    _stopped()
    changes = {"old_sha256": expected_current_sha256, "new_sha256": expected_backup_sha256}
    if dry_run:
        return _result(None, "Would validate and restore Manager configuration", changes)
    # No automatic cleanup: after exchange this private directory holds the
    # displaced entry, which must survive any failure to verify either side.
    work = Path(tempfile.mkdtemp(prefix=".salt-wazuh-recovery-", dir=path.parent.parent))
    candidate = work / path.name
    published = False
    try:
        with candidate.open("xb") as stream:
            stream.write(saved)
            stream.flush()
            os.fchown(stream.fileno(), meta.st_uid, meta.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(meta.st_mode))
            os.fsync(stream.fileno())
            staged = os.fstat(stream.fileno())
            # Keep the inode pinned: an unlink/recreate can otherwise reuse both
            # its inode number and ctime within one filesystem clock tick.
            _validate(candidate, major)
            _config_directory(path.parent, major)
            _directory(candidate.parent)
            if _snapshot(target, major) != saved:
                raise _Reject("Backup changed during restore")
            _unchanged(candidate, saved, staged)
            _unchanged(path, current, meta)
            _stopped()
            _exchange(candidate, path.name, parent_fd)
            published = True
        os.fsync(parent_fd)
        _sync(work)
        _sync(work.parent)
        displaced = _verify_moved(candidate, current, meta)
        live = _verify_moved(path, saved, staged)
        # An open writer can still modify the displaced inode during readback.
        if _identity(path.lstat()) != live or _identity(candidate.lstat()) != displaced:
            raise _Reject("File changed during exchange verification")
    except Exception:
        if published:
            # Never exchange back: another writer may already own the live name.
            return _result(
                False,
                "Replacement made but not verified; inspect live file and .salt-wazuh-recovery-* "
                "one level above the configuration directory",
                changes,
            )
        candidate.unlink(missing_ok=True)
        work.rmdir()
        raise
    try:
        candidate.unlink()
        work.rmdir()
    except OSError:
        return _result(False, "Replacement verified but recovery cleanup failed", changes)
    return _result(True, "Manager configuration restored and verified", changes)


def run(
    action,
    name,
    major,
    dry_run=False,
    confirm_restore=False,
    expected_current_sha256=None,
    expected_backup_sha256=None,
):
    """Return only fixed messages and digests, including on failure."""
    try:
        if (
            sys.platform != "linux"
            or os.geteuid() != _OWNER
            or type(major) is not int
            or major not in _PATHS
            or not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name)
            or type(dry_run) is not bool
        ):
            raise _Reject(
                "Require Linux root, Manager major 4 or 5 and a valid snapshot name and mode"
            )
        path = _ROOT / _PATHS[major]
        target = _ROOT / f"var/backups/salt-wazuh-xml-{major}" / (name + ".bak")
        # Pin the original from its first read so inode reuse cannot hide a swap.
        with _locked(path.parent, major) as parent_fd, _reading(path) as (current, meta):
            saved = _snapshot(target, major)
            if action == "status":
                return dict(
                    _result(True, "Manager configuration digests"),
                    current_sha256=_digest(current),
                    backup_sha256=None if saved is None else _digest(saved),
                )
            if action == "restore":
                return _restore(
                    path,
                    target,
                    major,
                    current,
                    meta,
                    saved,
                    dry_run,
                    parent_fd,
                    confirm_restore,
                    expected_current_sha256,
                    expected_backup_sha256,
                )
            if action == "create":
                return _create(path, target, major, current, meta, saved, dry_run)
            raise _Reject("Unknown backup action")
    except _Reject as exc:
        return _result(False, str(exc))
    except Exception:
        return _result(
            False, "Local operation failed; check files, permissions and lock, then verify status"
        )
