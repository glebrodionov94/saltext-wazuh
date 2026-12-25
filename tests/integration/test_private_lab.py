"""Opt-in negative transport checks. Never send live credentials to a test URL."""
import os
import secrets

import pytest

from saltext.wazuh.utils.client import ManagerClient
from saltext.wazuh.utils.config import Profile
from saltext.wazuh.utils.errors import APIError

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("case", ["untrusted", "unavailable", "unauthorized"])
def test_private_lab(case):
    if os.getenv("WAZUH_NEGATIVE_LAB") != "1":
        pytest.skip("Dedicated local manager with a self-signed lab certificate required")
    url = "https://localhost:55000" if case != "unavailable" else "https://localhost:1"
    verify = True if case == "untrusted" else os.environ["WAZUH_TEST_CA"]
    secret = secrets.token_urlsafe(16)
    profile = Profile(url, "saltext-negative-lab", secret, verify=verify, retries=0)
    with ManagerClient(profile) as client, pytest.raises(APIError) as caught:
        client.authenticate()
    assert secret not in str(caught.value)
    if case == "unauthorized":
        assert caught.value.status == 401
    else:
        assert caught.value.status is None
