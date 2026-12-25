import pytest

from saltext.wazuh.utils.config import load_profile
from saltext.wazuh.utils.errors import ConfigError


def config(**extra):
    return {"profiles": {"default": {"manager": {
        "url": "https://wazuh.example.org:55000",
        "username": "automation", "password": "do-not-log",
        **extra,
    }}}}


def test_default_and_repr():
    profile = load_profile(config())
    assert profile.verify is True
    assert profile.api_major == 4
    assert profile.timeout == (5, 30)
    assert "do-not-log" not in repr(profile)


def test_sdb_and_separate_ca():
    profile = load_profile(config(password="sdb://secret/password", ca_bundle="/ca.pem"),
                           resolver=lambda value: "resolved-password")
    assert profile.password == "resolved-password"
    assert profile.verify == "/ca.pem"


@pytest.mark.parametrize("extra", [
    {"url": "http://host:55000"},
    {"url": "https://user:password@host"},
    {"url": "https://host/foo"},
    {"url": "https://host?key=value"},
    {"url": "https://host:invalid"},
    {"url": "https://host#fragment"},
    {"url": "https://host "},
    {"verify": False},
    {"ca_bundle": False},
    {"connect_timeout": 0},
    {"read_timeout": float("nan")},
    {"page_size": 0},
    {"page_size": 1001},
    {"retries": 10},
    {"max_pages": True},
    {"api_major": 6},
    {"client_cert": "/cert.pem"},
    {"password": ""},
    {"trust_env": "yes"},
])
def test_bad_profiles(extra):
    with pytest.raises(ConfigError):
        load_profile(config(**extra))


def test_sdb_error_is_redacted():
    def bad(_):
        raise RuntimeError("secret-value")
    with pytest.raises(ConfigError) as caught:
        load_profile(config(password="sdb://profile/name"), resolver=bad)
    assert "secret-value" not in str(caught.value)
