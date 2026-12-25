"""Opt-in read-only tests against a real deployment; never run on public CI."""
import os

import pytest

from saltext.wazuh.utils.client import ManagerClient
from saltext.wazuh.utils.config import load_profile
from saltext.wazuh.utils.resources import agents, groups, manager_info

pytestmark = pytest.mark.integration


@pytest.fixture
def api():
    url = os.getenv("WAZUH_TEST_URL")
    if not url:
        pytest.skip("Set WAZUH_TEST_URL for real API tests")
    config = {"profiles": {"default": {"manager": {
        "url": url,
        "username": os.environ["WAZUH_TEST_USERNAME"],
        "password": os.environ["WAZUH_TEST_PASSWORD"],
        "ca_bundle": os.environ.get("WAZUH_TEST_CA") or True,
        "api_major": int(os.environ.get("WAZUH_TEST_API_MAJOR", "4")),
    }}}}
    with ManagerClient(load_profile(config)) as value:
        yield value


def test_manager_info(api):
    assert isinstance(manager_info(api), dict)


def test_agents(api):
    assert isinstance(agents(api), list)


def test_groups(api):
    assert isinstance(groups(api), list)
