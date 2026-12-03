"""Talks to the gateway's local status endpoint (status.listen in the config)."""

import http.client
import json
import socket


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path, timeout=3):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


class StatusClient:
    def __init__(self, addr, timeout=3):
        self.addr = addr or ""
        self.timeout = timeout

    def _conn(self):
        if self.addr.startswith("unix:"):
            return _UnixConn(self.addr[5:], self.timeout)
        host, _, port = self.addr.rpartition(":")
        return http.client.HTTPConnection(host.strip("[]"), int(port), timeout=self.timeout)

    def _req(self, method, path, headers=None):
        if not self.addr:
            raise ConnectionError("status endpoint not configured (set status.listen in the config)")
        c = self._conn()
        try:
            c.request(method, path, headers=headers or {})
            r = c.getresponse()
            body = r.read().decode("utf-8", "replace")
            return r.status, body
        finally:
            c.close()

    def status(self):
        code, body = self._req("GET", "/status")
        if code != 200:
            raise ConnectionError("status: HTTP %d %s" % (code, body.strip()))
        return json.loads(body)

    def recent(self, n=100):
        code, body = self._req("GET", "/recent?n=%d" % n)
        if code != 200:
            raise ConnectionError("recent: HTTP %d" % code)
        return json.loads(body)

    def reload(self):
        code, body = self._req("POST", "/reload", {"X-Pqcgate": "1"})
        if code == 200:
            return True, "gateway reloaded the config"
        try:
            return False, json.loads(body).get("error", body)
        except ValueError:
            return False, body.strip()
