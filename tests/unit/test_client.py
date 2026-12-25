from unittest.mock import Mock

import pytest
import requests

from saltext.wazuh.utils.client import IndexerClient, ManagerClient, agent_id, csv_ids, segment
from saltext.wazuh.utils.config import Profile
from saltext.wazuh.utils.errors import APIError, ConfigError, ProtocolError


@pytest.fixture
def api():
    with ManagerClient(Profile("https://example.org", "user", "secret", page_size=2)) as result:
        yield result


def page(items, total):
    return {"affected_items": items, "total_affected_items": total,
            "total_failed_items": 0, "failed_items": []}


def response(data=None, status=200):
    value = Mock()
    value.status_code = status
    value.json.return_value = data
    value.headers = {"Content-Type": "application/json"}
    return value


def test_authentication_and_tls(api, monkeypatch):
    sender = Mock(side_effect=[
        response({"error": 0, "data": {"token": "token"}}),
        response({"error": 0, "data": {"status": "active"}}),
    ])
    monkeypatch.setattr(api.session, "request", sender)
    assert api.request("GET", "/agents/summary/status") == {"status": "active"}
    assert api.session.verify is True
    assert api.session.trust_env is False
    assert sender.call_args_list[0].kwargs["auth"] == ("user", "secret")
    assert sender.call_args_list[1].kwargs["headers"]["Authorization"] == "Bearer token"
    assert not sender.call_args_list[1].kwargs["allow_redirects"]


def test_partial_error_on_http_200(api):
    with pytest.raises(APIError):
        api._unwrap({"error": 0, "data": {"failed_items": [{"id": "123"}],
                                         "total_failed_items": 1}})


def test_application_error_redacted(api):
    with pytest.raises(APIError) as caught:
        api._unwrap({"error": 42, "message": "secret-password"})
    assert caught.value.code == 42
    assert "secret-password" not in str(caught.value)


@pytest.mark.parametrize("data", [{}, {"error": "0"}, {"error": True}])
def test_invalid_envelope(api, data):
    with pytest.raises(ProtocolError):
        api._unwrap(data)


def test_paginate_all(api, monkeypatch):
    req = Mock(side_effect=[page([{"id": "001"}, {"id": "002"}], 3),
                            page([{"id": "003"}], 3)])
    monkeypatch.setattr(api, "request", req)
    assert [x["id"] for x in api.items("/agents", id_key="id")] == ["001", "002", "003"]
    assert req.call_args_list[1].kwargs["params"]["offset"] == 2


@pytest.mark.parametrize("pages", [
    [page([{"id": "001"}], 2), page([{"id": "001"}], 2)],
    [page([{"id": "001"}], 2), page([], 2)],
    [page([{"id": "001"}], 2), page([{"id": "002"}], 3)],
    [page([{}], 1)],
    [page([{"id": "001"}, {"id": "002"}], 1)],
])
def test_pagination_fail_closed(api, monkeypatch, pages):
    monkeypatch.setattr(api, "request", Mock(side_effect=pages))
    with pytest.raises(ProtocolError):
        api.items("/agents", id_key="id")


def test_pagination_limit(api, monkeypatch):
    monkeypatch.setattr(api, "request", Mock(return_value=page([], 100001)))
    with pytest.raises(ProtocolError):
        api.items("/agents")


def test_reauth_read_only(api, monkeypatch):
    api.token = "old"
    send = Mock(side_effect=[
        response(status=401),
        response({"error": 0, "data": {"token": "new"}}),
        response({"error": 0, "data": []}),
    ])
    monkeypatch.setattr(api.session, "request", send)
    assert api.request("GET", "/agents") == []
    assert send.call_count == 3


def test_no_mutation_replay(api, monkeypatch):
    api.token = "old"
    send = Mock(return_value=response(status=401))
    monkeypatch.setattr(api.session, "request", send)
    with pytest.raises(APIError):
        api.request("POST", "/groups", body={"group_id": "production"})
    assert send.call_count == 1
    retry = api.session.get_adapter("https://").max_retries
    assert retry.allowed_methods == frozenset({"GET", "HEAD"})
    assert retry.connect == 0 and retry.read == 0


def test_redirect_is_rejected(api, monkeypatch):
    api.token = "old"
    monkeypatch.setattr(api.session, "request", Mock(return_value=response(status=302)))
    with pytest.raises(APIError):
        api.request("GET", "/agents")


def test_transport_redaction(api, monkeypatch):
    api.token = "old"
    monkeypatch.setattr(api.session, "request", Mock(side_effect=requests.Timeout("secret-url")))
    with pytest.raises(APIError) as caught:
        api.request("GET", "/agents")
    assert "secret-url" not in str(caught.value)


def test_indexer_basic_auth(monkeypatch):
    with IndexerClient(Profile("https://indexer.example", "reader", "secret")) as idx:
        send = Mock(return_value=response({"status": "green"}))
        monkeypatch.setattr(idx.session, "request", send)
        assert idx.get("/_cluster/health") == {"status": "green"}
        assert send.call_args.kwargs["auth"] == ("reader", "secret")


@pytest.mark.parametrize("identifier", ["all", "000", 1, "001,002", "*", ""])
def test_agent_id_guard(identifier):
    with pytest.raises(ConfigError):
        agent_id(identifier)


@pytest.mark.parametrize("identifier", ["../foo", "a,b", "a%2fb", "/", "*", "..", "\\x"])
def test_segment_guard(identifier):
    with pytest.raises(ConfigError):
        segment(identifier)


def test_explicit_ids():
    assert csv_ids(["001", "002", "001"], agent_id) == "001,002"
    with pytest.raises(ConfigError):
        csv_ids(["all"])
