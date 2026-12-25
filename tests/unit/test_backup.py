"""Local filesystem tests only. Never invoke systemd or installed validators."""

import hashlib
import os
import stat
from types import SimpleNamespace

import pytest


def digest(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(params=[4, 5])
def manager(request, tmp_path, monkeypatch):
    from saltext.wazuh.modules import wazuh_backup as mod
    from saltext.wazuh.utils import backup

    monkeypatch.setattr(backup, "_ROOT", tmp_path)
    monkeypatch.setattr(backup, "_OWNER", os.geteuid())
    major = request.param
    path = tmp_path / (
        "var/ossec/etc/ossec.conf" if major == 4 else "etc/wazuh-manager/wazuh-manager.conf"
    )
    path.parent.mkdir(parents=True)
    store = tmp_path / f"var/backups/salt-wazuh-xml-{major}"
    store.parent.mkdir(parents=True)
    root = "ossec_config" if major == 4 else "wazuh_config"
    raw = f"<{root}><key>secret-value</key></{root}>\n".encode()
    if major == 4:
        raw += b"<ossec_config/>\n"
    path.write_bytes(raw)
    path.chmod(0o640)
    return SimpleNamespace(
        mod=mod,
        major=major,
        path=path,
        store=store,
        raw=raw,
        saved=store / "before.bak",
        backup=backup,
        root=tmp_path,
    )


def test_immutable_snapshot(manager):
    f = manager
    create = f.mod.create
    assert create("before", f.major, dry_run=True)["result"] is None
    assert not f.store.exists()
    result = create("before", f.major)
    assert result["result"] is True and result["changes"]["backup_sha256"] == digest(f.raw)
    assert "secret-value" not in str(result)
    assert stat.S_IMODE(f.store.stat().st_mode) == 0o700
    assert stat.S_IMODE(f.saved.stat().st_mode) == 0o600
    original = f.saved.stat()
    assert create("before", f.major)["changes"] == {}
    f.path.write_bytes(f.raw + b"\n")
    assert create("before", f.major)["result"] is False
    assert f.saved.stat().st_ctime_ns == original.st_ctime_ns
    info = f.mod.status("before", f.major)
    assert info["current_sha256"] == digest(f.path.read_bytes())
    assert info["backup_sha256"] == digest(f.raw)
    assert "secret-value" not in str(info)


@pytest.fixture
def restore(manager, monkeypatch):
    import subprocess

    f = manager
    f.commands = []
    f.systemd = "LoadState=masked\nActiveState=inactive\nSubState=dead\nMainPID=0\n"
    f.hook = None

    def fake(args, **opts):
        from pathlib import Path

        f.commands.append(args)
        assert opts["check"] and opts["timeout"] > 0
        assert opts["stderr"] == opts["stdin"] == subprocess.DEVNULL
        if args[:2] == ["/usr/bin/systemctl", "show"]:
            assert args[-1] == "wazuh-manager.service"
            return subprocess.CompletedProcess(args, 0, stdout=f.systemd)
        assert opts["stdout"] == subprocess.DEVNULL
        candidate = Path(args[-1])
        assert candidate.parent.parent == f.path.parent.parent
        assert stat.S_IMODE(candidate.parent.stat().st_mode) == 0o700
        assert candidate.read_bytes() == f.raw
        assert f.path.read_bytes() == f.new
        if f.hook:
            f.hook(candidate)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", fake)
    assert f.mod.create("before", f.major)["result"] is True
    f.new = f.raw.replace(b"secret-value", b"new-secret-value")
    f.path.write_bytes(f.new)
    f.kw = dict(
        name="before",
        major=f.major,
        confirm_restore=True,
        expected_current_sha256=digest(f.new),
        expected_backup_sha256=digest(f.raw),
    )
    return f


def test_verified_restore(restore):
    f = restore
    before = f.path.stat()
    plan = f.mod.restore(**f.kw, dry_run=True)
    assert plan["result"] is None and f.path.stat().st_ctime_ns == before.st_ctime_ns
    assert list(f.path.parent.iterdir()) == [f.path]
    assert all(c[1] == "show" for c in f.commands)
    f.commands.clear()
    result = f.mod.restore(**f.kw)
    assert result["result"] is True and "secret-value" not in str(result)
    assert (
        result["changes"]
        == plan["changes"]
        == {"old_sha256": digest(f.new), "new_sha256": digest(f.raw)}
    )
    assert f.path.read_bytes() == f.raw
    after = f.path.stat()
    assert after.st_ino != before.st_ino
    assert not list(f.path.parent.parent.glob(".salt-wazuh-recovery-*"))
    assert (after.st_uid, after.st_gid, after.st_mode) == (
        before.st_uid,
        before.st_gid,
        before.st_mode,
    )
    assert f.commands[0][1] == f.commands[-1][1] == "show"
    validators = [cmd[:-1] for cmd in f.commands[1:-1]]
    if f.major == 4:
        assert validators == [
            ["/var/ossec/bin/wazuh-remoted", "-t", "-c"],
            ["/var/ossec/bin/wazuh-analysisd", "-t", "-c"],
        ]
    else:
        assert validators == [
            ["/var/wazuh-manager/bin/wazuh-manager-conf", "--skip-file-checks", "validate", "-f"]
        ]
    f.commands.clear()
    same = f.mod.restore(**f.kw)
    assert same["result"] is True and not same["changes"] and not f.commands
    assert f.path.stat().st_ctime_ns == after.st_ctime_ns


@pytest.mark.parametrize(
    "override",
    [
        {"confirm_restore": False},
        {"confirm_restore": 1},
        {"expected_backup_sha256": None},
        {"expected_current_sha256": "0" * 64},
        {"expected_backup_sha256": "f" * 64},
        {"expected_current_sha256": None},
        {"dry_run": 0},
        {"name": "absent"},
    ],
)
def test_preconditions(restore, override):
    f = restore
    assert f.mod.restore(**(f.kw | override))["result"] is False
    assert f.path.read_bytes() == f.new and not f.commands


@pytest.mark.parametrize(
    "systemd",
    [
        "",
        "ActiveState=inactive",
        "LoadState=loaded",
        "LoadState=not-found",
        "ActiveState=active",
        "SubState=running",
        "MainPID=42",
    ],
)
def test_require_stopped(restore, systemd):
    f = restore
    if systemd and systemd != "ActiveState=inactive":
        key = systemd.split("=")[0]
        f.systemd = "\n".join(
            systemd if s.startswith(key + "=") else s for s in f.systemd.splitlines()
        )
    else:
        f.systemd = systemd
    for dry_run in [True, False]:
        assert f.mod.restore(**f.kw, dry_run=dry_run)["result"] is False
    assert f.path.read_bytes() == f.new and all(c[1] == "show" for c in f.commands)


def test_masked_without_service_properties(restore):
    f = restore
    f.systemd = f.systemd.removesuffix("MainPID=0" + os.linesep)
    assert f.mod.restore(**f.kw)["result"] is True
    assert f.path.read_bytes() == f.raw


def test_unmasked_after_final_file_check(restore, monkeypatch):
    f = restore
    unchanged = f.backup._unchanged

    def unmask(path, *args):
        unchanged(path, *args)
        if path == f.path:
            f.systemd = f.systemd.replace("LoadState=masked", "LoadState=loaded")

    monkeypatch.setattr(f.backup, "_unchanged", unmask)
    result = f.mod.restore(**f.kw)
    assert result["result"] is False and not result["changes"]
    assert "masked" in result["comment"]
    assert f.path.read_bytes() == f.new


def test_state_lifecycle(restore, monkeypatch):
    from saltext.wazuh.states import wazuh_backup as state

    f = restore
    opts = {"test": True}
    monkeypatch.setattr(state, "__opts__", opts, raising=False)
    plan = state.snapshot("later", f.major)
    assert plan["name"] == "later" and plan["result"] is None
    assert not (f.store / "later.bak").exists()
    assert state.restored(**f.kw)["result"] is None
    assert f.path.read_bytes() == f.new
    opts["test"] = False
    assert state.snapshot("later", f.major)["result"] is True
    assert state.snapshot("later", f.major)["changes"] == {}
    assert state.restored("before", f.major)["result"] is False
    applied = state.restored(**f.kw)
    assert applied["result"] is True and applied["changes"] and applied["name"] == "before"
    assert not state.restored(**f.kw)["changes"]
    assert "secret-value" not in str(applied)


@pytest.mark.parametrize(
    "problem", ["reject", "timeout", "candidate", "inode", "current", "backup", "started"]
)
def test_conflicts_and_errors(restore, problem):
    import subprocess

    f = restore

    def conflict(candidate):
        if problem == "reject":
            raise subprocess.CalledProcessError(1, "secret-value")
        if problem == "timeout":
            raise subprocess.TimeoutExpired("secret-value", 60)
        if problem == "candidate":
            candidate.write_bytes(b"corrupt")
        if problem == "inode":
            candidate.unlink()
            candidate.write_bytes(f.raw)
            candidate.chmod(0o640)
        if problem == "current":
            f.path.write_bytes(b"external edit")
        if problem == "backup":
            f.saved.write_bytes(b"corrupt")
        if problem == "started":
            f.systemd = "ActiveState=active"

    f.hook = conflict
    result = f.mod.restore(**f.kw)
    assert result["result"] is False and "secret-value" not in str(result)
    assert f.path.read_bytes() == (b"external edit" if problem == "current" else f.new)
    assert list(f.path.parent.iterdir()) == [f.path]


def test_lock(restore):
    import fcntl

    f = restore
    fd = os.open(f.path.parent, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert f.mod.restore(**f.kw)["result"] is False
        assert f.mod.create("other", f.major)["result"] is False
    finally:
        os.close(fd)
    assert f.path.read_bytes() == f.new and not f.commands


@pytest.mark.parametrize("name", [None, 42, "", "..", "./here", "a/b", "/etc", "a\n", "a" * 65])
def test_invalid_names(manager, name):
    f = manager
    assert f.mod.create(name, f.major)["result"] is False
    assert not f.store.exists()


@pytest.mark.parametrize("major", [True, 4.0, "4", 6, []])
def test_invalid_major(manager, major):
    f = manager
    assert f.mod.create("before", major)["result"] is False
    assert not f.store.exists()


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<other/>",
        b"<broken",
        b"\xff",
        b"<!DOCTYPE secret-value>",
        b" " * (2 * 1024 * 1024 + 1),
    ],
)
def test_bad_xml(manager, data):
    f = manager
    f.path.write_bytes(data)
    result = f.mod.create("before", f.major)
    assert result["result"] is False and "secret-value" not in str(result)
    assert not f.store.exists()


@pytest.mark.parametrize("item", ["path", "saved"])
@pytest.mark.parametrize(
    "problem", ["symlink", "hardlink", "fifo", "directory", "mode", "parent", "writable"]
)
def test_reject_unsafe_paths(restore, item, problem):
    f = restore
    path = getattr(f, item)
    other = f.root / "other"
    if problem == "mode":
        path.chmod(0o644)
    elif problem == "writable":
        path.parent.chmod(0o770)
    elif problem == "parent":
        path.parent.rename(other)
        path.parent.symlink_to(other)
    elif problem == "hardlink":
        os.link(path, other)
    else:
        path.rename(other)
        if problem == "symlink":
            path.symlink_to(other)
        elif problem == "fifo":
            os.mkfifo(path)
        else:
            path.mkdir()
    assert f.mod.restore(**f.kw)["result"] is False
    assert f.mod.create("before", f.major)["result"] is False
    assert not f.commands


def test_corrupt_backup(restore):
    f = restore
    f.saved.write_bytes(f.saved.read_bytes().replace(b"secret-value", b"other-secret"))
    assert f.mod.status("before", f.major)["result"] is False
    assert f.mod.restore(**f.kw)["result"] is False
    assert f.path.read_bytes() == f.new and not f.commands


def test_capacity(manager):
    f = manager
    for n in range(32):
        assert f.mod.create(str(n), f.major)["result"] is True
    assert f.mod.create("overflow", f.major)["result"] is False
    assert f.mod.create("0", f.major)["result"] is True
    assert len(list(f.store.iterdir())) == 32


def test_noop_still_requires_authorization(restore):
    f = restore
    f.path.write_bytes(f.raw)
    for override in [
        {"confirm_restore": False},
        {"expected_current_sha256": None},
        {"expected_backup_sha256": "0" * 64},
    ]:
        assert f.mod.restore(**(f.kw | override))["result"] is False
    assert not f.commands


def test_publication_collision(manager, monkeypatch):
    f = manager
    link = os.link

    def collision(src, dst, **kwargs):
        dst.write_bytes(b"existing")
        return link(src, dst, **kwargs)

    monkeypatch.setattr(os, "link", collision)
    assert f.mod.create("before", f.major)["result"] is False
    assert f.saved.read_bytes() == b"existing"
    assert list(f.store.iterdir()) == [f.saved]


@pytest.mark.parametrize("race", ["edit", "replace", "symlink"])
def test_displaced_conflict_retained(restore, monkeypatch, race):
    f = restore
    unchanged = f.backup._unchanged
    displaced = []

    def intervene(path, *args):
        unchanged(path, *args)
        if path != f.path:
            return
        if race == "edit":
            # Keep the inode, length and mtime: verification must compare bytes.
            before = path.stat()
            path.write_bytes(f.new.replace(b"new-", b"alt-"))
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        else:
            other = path.with_name("other")
            if race == "replace":
                # Identical bytes and metadata, different inode.
                import shutil

                shutil.copy2(path, other)
            else:
                other.symlink_to(f.saved)
            other.replace(path)
        displaced.append(path.lstat())

    monkeypatch.setattr(f.backup, "_unchanged", intervene)
    result = f.mod.restore(**f.kw)
    assert displaced and result["result"] is False
    assert result["changes"] == {"old_sha256": digest(f.new), "new_sha256": digest(f.raw)}
    assert "recovery" in result["comment"] and "secret-value" not in str(result)
    assert f.path.read_bytes() == f.raw  # Never overwrite a second writer to roll back.
    retained = recovery_file(f)
    assert os.path.samestat(retained.lstat(), displaced[0])
    if race == "symlink":
        assert retained.readlink() == f.saved
    else:
        expected = f.new if race == "replace" else f.new.replace(b"new-", b"alt-")
        assert retained.read_bytes() == expected


def recovery_file(f):
    (work,) = f.path.parent.parent.glob(".salt-wazuh-recovery-*")
    assert work.stat().st_uid == os.geteuid()
    assert stat.S_IMODE(work.stat().st_mode) == 0o700
    return work / f.path.name


@pytest.mark.parametrize("missing", [True, False])
def test_exchange_unavailable(restore, monkeypatch, missing):
    import ctypes

    f = restore
    original = f.path.stat()

    def unsupported(*args):
        return -1

    libc = SimpleNamespace() if missing else SimpleNamespace(renameat2=unsupported)
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **kw: libc)
    result = f.mod.restore(**f.kw)
    assert result["result"] is False and not result["changes"]
    assert "exchange" in result["comment"]
    assert f.path.read_bytes() == f.new and os.path.samestat(f.path.stat(), original)
    assert not list(f.path.parent.parent.glob(".salt-wazuh-recovery-*"))


def test_post_exchange_readback(restore, monkeypatch):
    f = restore
    original = f.path.stat()
    read = f.backup._read

    def conflict(path, **kwargs):
        if path == f.path and not os.path.samestat(path.stat(), original):
            path.write_bytes(b"unexpected")
        return read(path, **kwargs)

    monkeypatch.setattr(f.backup, "_read", conflict)
    result = f.mod.restore(**f.kw)
    assert result["result"] is False and "not verified" in result["comment"]
    assert f.path.read_bytes() == b"unexpected"
    assert recovery_file(f).read_bytes() == f.new


@pytest.mark.parametrize("side", ["live", "displaced"])
def test_change_during_exchange_verification(restore, monkeypatch, side):
    f = restore
    original = f.path.stat()
    read = f.backup._read

    def conflict(path, **kwargs):
        data, meta = read(path, **kwargs)
        if path == f.path and not os.path.samestat(meta, original):
            if side == "live":
                replacement = path.with_name("other")
                replacement.write_bytes(data)
                replacement.chmod(0o640)
                replacement.replace(path)
            else:
                writer.seek(0, os.SEEK_END)
                writer.write(b"external edit")
        return data, meta

    monkeypatch.setattr(f.backup, "_read", conflict)
    with f.path.open("r+b", buffering=0) as writer:
        result = f.mod.restore(**f.kw)
    assert result["result"] is False and result["changes"]
    assert os.path.samestat(recovery_file(f).stat(), original)
    if side == "displaced":
        assert recovery_file(f).read_bytes().endswith(b"external edit")


def test_systemd_unavailable(restore, monkeypatch):
    import subprocess

    f = restore

    def fail(*args, **kwargs):
        raise OSError("secret-value")

    monkeypatch.setattr(subprocess, "run", fail)
    result = f.mod.restore(**f.kw)
    assert result["result"] is False and "secret-value" not in str(result)
    assert f.path.read_bytes() == f.new


def test_no_execution_in_dry_run(restore, monkeypatch):
    f = restore
    writes = []

    def unexpected(*args, **kwargs):
        writes.append(True)
        raise OSError

    monkeypatch.setattr(f.backup.tempfile, "mkdtemp", unexpected)
    monkeypatch.setattr(f.backup.tempfile, "NamedTemporaryFile", unexpected)
    monkeypatch.setattr(f.backup, "_validate", unexpected)
    assert f.mod.restore(**f.kw, dry_run=True)["result"] is None
    assert f.mod.create("other", f.major, dry_run=True)["result"] is None
    assert not writes


def test_bad_ancestor(manager):
    f = manager
    real = f.root / "redirected"
    (f.root / "var").rename(real)
    (f.root / "var").symlink_to(real)
    assert f.mod.create("before", f.major)["result"] is False
    assert not f.store.exists()


def test_vendor_layout(restore, monkeypatch):
    import grp
    import pwd

    f = restore
    vendor = 'wazuh' if f.major == 4 else 'wazuh-manager'
    f.path.parent.chmod(0o770)
    exe = f.root / ('var/ossec/bin/wazuh-analysisd' if f.major == 4 else 'var/wazuh-manager/bin/wazuh-manager-conf')
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.touch(mode=0o750)
    monkeypatch.setattr(pwd, 'getpwnam', lambda n: SimpleNamespace(pw_uid=os.geteuid() if n == vendor else -1))
    monkeypatch.setattr(grp, 'getgrnam', lambda n: SimpleNamespace(gr_gid=os.getegid() if n == vendor else -1))
    assert f.mod.status('before', f.major)['result'] is True
    assert f.mod.create('after', f.major)['result'] is True
    assert f.mod.restore(**f.kw)['result'] is True
    assert f.path.read_bytes() == f.raw
    exe.unlink()
    assert f.mod.status('before', f.major)['result'] is False
    exe.touch(mode=0o750)
    f.path.parent.chmod(0o777)
    assert f.mod.status('before', f.major)['result'] is False
    f.path.parent.chmod(0o770)
    monkeypatch.setattr(grp, 'getgrnam', lambda n: SimpleNamespace(gr_gid=-1))
    assert f.mod.create('bad', f.major)['result'] is False
