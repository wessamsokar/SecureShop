"""Shared test helpers: start a real SecureShop server in a subprocess."""
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests

from secureshop.security.t06_keystroke import DEFAULT_SAMPLE_JSON
from secureshop.security.t09_totp import totp_code

ROOT = Path(__file__).resolve().parent.parent
ADMIN_TOTP_SECRET = "JBSWY3DPEHPK3PXP"
_ORIG_POST = requests.Session.post


def _csrf_aware_post(self, url, data=None, json=None, **kwargs):
    """Automatically attach the session's CSRF token unless self.raw_csrf is True."""
    if not getattr(self, "raw_csrf", False) and (data is None or isinstance(data, dict)):
        data = dict(data or {})
        if "csrf_token" not in data:
            token = getattr(self, "_csrf_token", None)
            if not token:
                base = url.split("/", 3)[:3]
                page = self.get("/".join(base) + "/login")
                m = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.text)
                if m:
                    token = m.group(1)
                    self._csrf_token = token
            if token:
                data["csrf_token"] = token
    resp = _ORIG_POST(self, url, data=data, json=json, **kwargs)
    if url.endswith("/logout"):
        self._csrf_token = None
    return resp


requests.Session.post = _csrf_aware_post


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LiveServer:
    def __init__(self, tmp_path, naive="", env="dev"):
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.port = free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.db_path = tmp_path / "test.db"
        self.log_path = tmp_path / "server.log"
        self._log_fh = None
        self.proc = None
        self.naive = naive
        self.env = env

    def start(self):
        cfg = os.environ.copy()
        cfg["SECURESHOP_ENV"] = self.env
        cfg["SECURESHOP_NAIVE"] = self.naive
        cfg["SECURESHOP_DB"] = str(self.db_path)
        cmd = [sys.executable, str(ROOT / "run.py"), "--port", str(self.port), "--reset-db"]
        if self.env == "prod":
            cmd.append("--prod")
        self._log_fh = open(self.log_path, "w", encoding="utf-8")
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(ROOT),
            env=cfg,
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
            text=True,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.log_path.exists() and "SecureShop running" in self.log_path.read_text(encoding="utf-8"):
                try:
                    r = requests.get(f"{self.base_url}/healthz", timeout=0.5)
                    if r.status_code == 200:
                        return self
                except requests.RequestException:
                    pass
            if self.proc.poll() is not None:
                out = self.log_path.read_text(encoding="utf-8") if self.log_path.exists() else ""
                raise RuntimeError(f"Server exited early:\n{out}")
            time.sleep(0.05)
        self.stop()
        raise RuntimeError("Server did not start in time")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self._log_fh:
            self._log_fh.close()
            self._log_fh = None


@pytest.fixture
def server(tmp_path):
    srv = LiveServer(tmp_path).start()
    yield srv
    srv.stop()


def login_as(session, base_url, email, password, totp_secret=None):
    r = session.post(
        f"{base_url}/login",
        data={"email": email, "password": password, "keystroke_json": DEFAULT_SAMPLE_JSON},
    )
    assert r.status_code == 200
    if "/login/2fa" in r.url:
        if totp_secret is None and email == "admin@secureshop.test":
            totp_secret = ADMIN_TOTP_SECRET
        if totp_secret:
            code = totp_code(totp_secret)
        else:
            inbox = session.get(f"{base_url}/dev/inbox.json", params={"to": email}).json()
            match = re.search(r"(\d{4,6})", inbox[0]["body"])
            code = match.group(1)
        r = session.post(f"{base_url}/login/2fa", data={"code": code})
        assert r.status_code == 200
    assert "Log out" in r.text
    return r
