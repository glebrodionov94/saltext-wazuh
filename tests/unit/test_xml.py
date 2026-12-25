import pytest

from saltext.wazuh.utils.errors import ConfigError
from saltext.wazuh.utils.xml import digest


def test_whitespace_and_attributes():
    before = '<agent_config os="Linux" name="host"><syscheck><disabled>no</disabled></syscheck></agent_config>'
    after = '<agent_config name="host" os="Linux">\n <syscheck>\n  <disabled>no</disabled>\n </syscheck>\n</agent_config>'
    assert digest(before) == digest(after)
    assert digest(before) != digest(after.replace(">no<", ">yes<"))


def test_multiple_sections():
    assert len(digest("<agent_config/><agent_config/>")) == 64


@pytest.mark.parametrize("xml", [
    "<broken>", "<other/>", "", '<!DOCTYPE x [<!ENTITY x "a">]><agent_config>&x;</agent_config>',
])
def test_invalid_xml(xml):
    with pytest.raises(ConfigError):
        digest(xml)
