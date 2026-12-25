"""Wazuh and OpenSearch HTTP clients with bounded, read-only retries."""
from collections.abc import Mapping
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .errors import APIError, ConfigError, ProtocolError

_RETRY = (429, 502, 503, 504)


def segment(value):
    """Encode exactly one path segment, rejecting separators and wildcard scopes."""
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        raise ConfigError("Invalid identifier")
    value = str(value)
    if not value or value in (".", "..") or any(c in value for c in "/\\,?&#%*"):
        raise ConfigError("Invalid identifier")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ConfigError("Invalid identifier")
    return quote(value, safe="")


def integer_id(value):
    if isinstance(value, bool) or not str(value).isascii() or not str(value).isdigit():
        raise ConfigError("Expected a numeric ID")
    return int(value)


def agent_id(value):
    if not isinstance(value, str) or len(value) < 3 or not value.isascii() or not value.isdigit():
        raise ConfigError("Expected an agent ID string (preserve leading zeros)")
    if int(value) == 0:
        raise ConfigError("Manager agent ID 000 is not allowed")
    return value


def csv_ids(values, validator=segment):
    if not isinstance(values, (list, tuple)) or not values:
        raise ConfigError("Provide a nonempty explicit list of IDs")
    checked = []
    for value in values:
        validator(value)
        if str(value).lower() == "all":
            raise ConfigError("Wildcard scope is not allowed")
        checked.append(str(value))
    return ",".join(dict.fromkeys(checked))


class HTTPClient:
    """A session is owned by a single operation and closed by the caller."""

    def __init__(self, profile):
        self.profile = profile
        self.session = requests.Session()
        self.session.trust_env = profile.trust_env
        self.session.verify = profile.verify
        if profile.cert:
            self.session.cert = profile.cert
        retry = Retry(
            total=profile.retries, connect=0, read=0, status=profile.retries,
            redirect=0, allowed_methods=frozenset({"GET", "HEAD"}),
            status_forcelist=_RETRY, backoff_factor=0.25,
            respect_retry_after_header=False, raise_on_status=False,
        )
        self.session.mount("https://", HTTPAdapter(max_retries=retry))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.session.close()

    def _send(self, method, path, **kwargs):
        if not path.startswith("/") or path.startswith("//") or "?" in path or "#" in path:
            raise ConfigError("Expected an internal API path")
        try:
            response = self.session.request(
                method, self.profile.url + path,
                timeout=self.profile.timeout, verify=self.profile.verify,
                allow_redirects=False, **kwargs,
            )
        except requests.RequestException:
            raise APIError(f"{method} request failed (transport or TLS error)") from None
        if not 200 <= response.status_code < 300:
            raise APIError(
                f"{method} request rejected (HTTP {response.status_code})",
                status=response.status_code,
            )
        return response

    @staticmethod
    def _json(response):
        try:
            value = response.json()
        except ValueError:
            raise ProtocolError("API did not return valid JSON") from None
        if not isinstance(value, dict):
            raise ProtocolError("API response is not a JSON object")
        return value


class ManagerClient(HTTPClient):
    """Wazuh manager API; JWT authentication and strict response envelope checks."""

    def __init__(self, profile):
        super().__init__(profile)
        self.token = None

    def authenticate(self):
        response = self._send(
            "POST", "/security/user/authenticate",
            auth=(self.profile.username, self.profile.password),
            headers={"Accept": "application/json"},
        )
        data = self._unwrap(self._json(response))
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token or any(c.isspace() for c in token):
            raise ProtocolError("Authentication response lacks a usable token")
        self.token = token

    @staticmethod
    def _unwrap(value):
        if type(value.get("error")) is not int:
            raise ProtocolError("Missing or invalid Wazuh error field")
        if value["error"] != 0:
            raise APIError("Wazuh returned an application error", code=value["error"])
        data = value.get("data")
        if isinstance(data, Mapping):
            if data.get("total_failed_items", 0) != 0 or data.get("failed_items"):
                raise APIError("Wazuh reported failed items")
        # A few successful endpoints (e.g. configuration upload) return only message/error.
        return data if "data" in value else {}

    def request(self, method, path, params=None, body=None, raw_xml=None, raw=False,
                binary=None):
        if not self.token:
            self.authenticate()
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}
        options = {"params": params, "headers": headers}
        if binary is not None:
            headers["Content-Type"] = "application/octet-stream"
            options["data"] = binary
        elif raw_xml is not None:
            headers["Content-Type"] = "application/xml"
            options["data"] = raw_xml.encode("utf-8")
        elif body is not None:
            options["json"] = body
        if raw:
            headers["Accept"] = "*/*"
        try:
            response = self._send(method, path, **options)
        except APIError as exc:
            # Never replay writes automatically, including after authentication failures.
            if exc.status != 401 or method not in ("GET", "HEAD"):
                raise
            self.authenticate()
            headers["Authorization"] = f"Bearer {self.token}"
            response = self._send(method, path, **options)
        if raw:
            if "json" in response.headers.get("Content-Type", "").lower():
                self._unwrap(self._json(response))
                raise ProtocolError("Expected raw file content, got JSON")
            return response.text
        return self._unwrap(self._json(response))

    def items(self, path, params=None, id_key=None):
        """Read every page or fail; never silently return a truncated result."""
        params = dict(params or {})
        if "offset" in params or "limit" in params:
            raise ConfigError("Pagination is controlled by the profile")
        result = []
        seen = set()
        offset = 0
        total = None
        for _ in range(self.profile.max_pages):
            page = self.request("GET", path, params={
                **params, "offset": offset, "limit": self.profile.page_size
            })
            if not isinstance(page, Mapping):
                raise ProtocolError("Invalid paginated response")
            items = page.get("affected_items")
            current = page.get("total_affected_items")
            if not isinstance(items, list) or type(current) is not int or current < 0:
                raise ProtocolError("Invalid pagination fields")
            if total is None:
                total = current
                if total > self.profile.max_items:
                    raise ProtocolError("Result exceeds configured max_items")
            elif total != current:
                raise ProtocolError("Collection changed during pagination; retry the read")
            if len(items) > self.profile.page_size or offset + len(items) > total:
                raise ProtocolError("Inconsistent pagination")
            for item in items:
                if id_key is not None:
                    if not isinstance(item, Mapping) or id_key not in item:
                        raise ProtocolError("Missing item identity")
                    identity = str(item[id_key])
                    if identity in seen:
                        raise ProtocolError("Duplicate item across pages")
                    seen.add(identity)
                result.append(item)
            offset += len(items)
            if offset == total:
                return result
            if not items:
                raise ProtocolError("Unexpected empty page")
        raise ProtocolError("Pagination exceeds configured max_pages")


class IndexerClient(HTTPClient):
    """Authenticated JSON operations on the separate OpenSearch endpoint."""

    def get(self, path, params=None):
        return self.request("GET", path, params=params)

    def request(self, method, path, params=None, body=None):
        response = self._send(
            method, path, params=params, json=body,
            auth=(self.profile.username, self.profile.password),
            headers={"Accept": "application/json"},
        )
        data = self._json(response)
        if "error" in data:
            raise APIError("Indexer returned an application error")
        return data
