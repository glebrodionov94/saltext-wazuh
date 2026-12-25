"""Exercise the installed Salt loader and real HTTPS transport with a local API fixture."""
import json
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

pytestmark = pytest.mark.functional


class APIHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def valid(self):
        if self.headers.get("Authorization") == "Bearer fixture-token":
            return True
        self.send({"error": 1}, 401)
        return False

    def items(self, values):
        query = parse_qs(urlsplit(self.path).query)
        offset = int(query.get("offset", ["0"])[0])
        limit = int(query.get("limit", ["500"])[0])
        self.send({"error": 0, "data": {"affected_items": values[offset:offset+limit],
                                       "total_affected_items": len(values),
                                       "total_failed_items": 0, "failed_items": []}})

    def do_GET(self):
        if not self.valid():
            return
        path = urlsplit(self.path).path
        if path == "/":
            self.send({"error": 0, "data": {"api_version": "v5.0.4", "hostname": "fixture"}})
        elif path == "/groups":
            self.items([{"name": name} for name in sorted(self.server.groups)])
        elif path == "/agents":
            self.items([{"id": "001", "name": "fixture", "group": sorted(self.server.memberships)}])
        else:
            self.send({"error": 1}, 404)

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/security/user/authenticate":
            if self.headers.get("Authorization") != "Basic dGVzdDpmaXh0dXJl":
                self.send({"error": 1}, 401)
                return
            self.send({"error": 0, "data": {"token": "fixture-token"}})
            return
        if not self.valid():
            return
        if path == "/groups":
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            name = data["group_id"]
            self.server.writes += 1
            self.server.groups.add(name)
            self.send({"error": 0, "message": "created"})
        else:
            self.send({"error": 1}, 404)

    def do_PUT(self):
        if not self.valid():
            return
        path = urlsplit(self.path).path
        if path == "/agents/001/group/production":
            self.server.memberships.add("production")
            self.server.writes += 1
            self.send({"error": 0, "data": {"affected_items": ["001"],
                                           "total_affected_items": 1, "total_failed_items": 0}})
        else:
            self.send({"error": 1}, 404)


@pytest.fixture
def endpoint(tmp_path):
    if not shutil.which("openssl") or not shutil.which("salt-call"):
        pytest.skip("OpenSSL and installed Salt are required")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    server = ThreadingHTTPServer(("127.0.0.1", 0), APIHandler)
    server.groups = {"default"}
    server.memberships = {"default"}
    server.writes = 0
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, cert
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_salt_real_loader_and_idempotency(endpoint, tmp_path):
    server, cert = endpoint
    config = tmp_path / "minion"
    config.write_text(json.dumps({
        "id": "saltext-wazuh-test",
        "file_client": "local",
        "minion_id_caching": False,
        "root_dir": str(tmp_path),
        "log_file": str(tmp_path / "minion.log"),
        "cachedir": str(tmp_path / "cache"),
        "pki_dir": str(tmp_path / "pki"),
        "sock_dir": str(tmp_path / "sock"),
        "pidfile": str(tmp_path / "minion.pid"),
        "wazuh": {"profiles": {"default": {"manager": {
            "url": f"https://127.0.0.1:{server.server_port}",
            "username": "test", "password": "fixture",
            "ca_bundle": str(cert), "api_major": 5, "page_size": 1, "retries": 0,
        }}}},
    }))

    def call(*args):
        process = subprocess.run(["salt-call", "--local", f"--config-dir={tmp_path}",
                                  "--retcode-passthrough", "--out=json", "--log-level=error",
                                  *args], text=True, capture_output=True, timeout=90)
        assert process.returncode == 0, process.stderr + process.stdout
        return json.loads(process.stdout)["local"]

    def state(*args):
        result = call("state.single", *args)
        assert len(result) == 1
        return next(iter(result.values()))

    assert call("wazuh_manager.api_info")["api_version"] == "v5.0.4"
    assert call("wazuh_group.list") == [{"name": "default"}]
    dry = state("wazuh_group.present", "production", "test=True")
    assert dry["result"] is None and server.writes == 0
    applied = state("wazuh_group.present", "production")
    assert applied["result"] is True and applied["changes"] and server.writes == 1
    repeat = state("wazuh_group.present", "production")
    assert repeat["result"] is True and not repeat["changes"] and server.writes == 1
    assert call("wazuh_group.list") == [{"name": "default"}, {"name": "production"}]
    dry = state("wazuh_agent.managed", "fixture", "groups=['production']", "test=True")
    assert dry["result"] is None and server.writes == 1
    applied = state("wazuh_agent.managed", "fixture", "groups=['production']")
    assert applied["result"] is True and server.writes == 2
    repeat = state("wazuh_agent.managed", "fixture", "groups=['production']")
    assert repeat["result"] is True and not repeat["changes"] and server.writes == 2
    assert server.memberships == {"default", "production"}
