"""Explicitly enabled mutation checks inside a disposable, offline manager guest."""
import json
import os
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest

from saltext.wazuh.utils.client import ManagerClient
from saltext.wazuh.utils.config import load_profile
from saltext.wazuh.utils.resources import rbac_find, remove_rbac
from saltext.wazuh.utils.ruleset import current_rule, rule_path

pytestmark = pytest.mark.integration
ROOT = Path("/srv/lab")


@pytest.fixture
def manager():
    if os.getenv("WAZUH_MUTATION_LAB") != "1":
        pytest.skip("Set WAZUH_MUTATION_LAB only inside the isolated lab")
    if (Path("/run/systemd/container").read_text().strip() != "systemd-nspawn"
            or os.listdir("/sys/class/net") != ["lo"]):
        pytest.fail("Expected a network-isolated systemd-nspawn guest")
    profile = load_profile(json.loads((ROOT / "conf/minion").read_text())["wazuh"])
    if profile.url != "https://localhost:55000" or profile.trust_env or profile.api_major != 4:
        pytest.fail("Not a local Wazuh 4 lab profile")
    with ManagerClient(profile) as api:
        yield api


def state(fun, name, **opts):
    args = [f"{k}={json.dumps(v)}" for k, v in opts.items()]
    proc = subprocess.run(["salt-call", "--local", "-c", str(ROOT / "conf"), "--out=json",
                           "--retcode-passthrough", "-l", "error", "state.single", fun, name,
                           *args], text=True, capture_output=True, timeout=90, check=False)
    if proc.returncode:
        pytest.fail(f"{fun} failed; inspect the private manager and Salt logs")
    result, = json.loads(proc.stdout)["local"].values()
    return result


def converge(fun, name, **opts):
    applied = state(fun, name, **opts)
    assert applied["result"] is True and applied["changes"]
    repeat = state(fun, name, **opts)
    assert repeat["result"] is True and repeat["changes"] == {}


def test_local_role_policy(manager):
    role = "saltlab" + uuid4().hex[:12]
    policy = role + "policy"
    permissions = {"actions": ["agent:read"], "resources": ["agent:id:001"], "effect": "allow"}
    for kind, name in (("roles", role), ("policies", policy)):
        assert rbac_find(manager, kind, name) is None
    try:
        assert state("wazuh_rbac.role_present", role, test=True)["result"] is None
        assert rbac_find(manager, "roles", role) is None
        converge("wazuh_rbac.role_present", role)
        converge("wazuh_rbac.policy_present", policy, policy=permissions)
        assert state("wazuh_rbac.role_policies", role, policies=[policy], test=True)["result"] is None
        assert not rbac_find(manager, "roles", role)["policies"]
        converge("wazuh_rbac.role_policies", role, policies=[policy])
        assert rbac_find(manager, "roles", role)["policies"] == [
            rbac_find(manager, "policies", policy)["id"]
        ]
    finally:
        for kind, name in (("roles", role), ("policies", policy)):
            record = rbac_find(manager, kind, name)
            if record:
                remove_rbac(manager, kind, record["id"], name)


@pytest.mark.parametrize("kind", ["rules", "decoders"])
def test_local_xml(manager, kind):
    tag = "saltlab" + uuid4().hex[:12]
    name = tag + ".xml"
    src = ROOT / "wazuh-formula" / name
    path, directory = rule_path(kind, name)
    target = Path("/var/ossec") / directory / name
    if target.exists() or src.exists() or current_rule(manager, kind, name) is not None:
        pytest.fail("Unexpected lab filename collision")
    xml = (f'<group name="{tag},"><rule id="119913" level="3"><match>{tag}</match>'
           f'<description>Disposable {tag}</description></rule></group>' if kind == "rules" else
           f'<decoder name="{tag}"><program_name>^{tag}$</program_name></decoder>')
    src.write_text(xml)
    opts = {"source": "salt://" + name, "kind": kind}
    try:
        assert state("wazuh_ruleset.file_present", name, test=True, **opts)["result"] is None
        assert not target.exists()
        converge("wazuh_ruleset.file_present", name, **opts)
        assert target.is_file() and tag in target.read_text()
        first = current_rule(manager, kind, name)
        src.write_text(xml.replace(tag, tag + "v2"))
        converge("wazuh_ruleset.file_present", name, allow_update=True, **opts)
        assert first != current_rule(manager, kind, name)
    finally:
        src.unlink(missing_ok=True)
        if target.is_file() and tag in target.read_text():
            manager.request("DELETE", path, params={"relative_dirname": directory})
        assert not target.exists()
