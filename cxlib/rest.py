"""AOS-CX REST client.

Each step declares the permissions it needs. A write that was not declared is rejected before it is sent:
  (none)        GET plus login/logout only                 -> step1 check / step4 verify
  PERM_UPLOAD   upload an image to primary/secondary       -> step2 stage
  PERM_SAVE     write memory (startup-config <- running)    -> step3 reboot
  PERM_BOOT     boot the selected partition                -> step3 reboot
"""
from __future__ import annotations

import requests

from .common import PARTITIONS, AuthError, Device, LoginHttpError, PolicyError, StepError

PERM_UPLOAD = "upload_image"
PERM_SAVE = "save_config"
PERM_BOOT = "boot"

# Tried in order when GET /rest does not identify a version (10.04 through 10.17). An unsupported version returns 404 and does not authenticate
API_CANDIDATES = ("v10.17", "v10.16", "v10.15", "v10.14", "v10.13", "v10.12", "v10.11", "v10.10", "v10.09",
                  "v10.08", "v10.07", "v10.06", "v10.05", "v10.04")


def _https_base(ip: str, port: int) -> str:
    """Bracket IPv6 literals. https://2001:db8::10 is not a valid URL."""
    host = f"[{ip}]" if ":" in str(ip) else str(ip)
    return f"https://{host}" if port == 443 else f"https://{host}:{port}"


class CXClient:
    def __init__(self, dev: Device, conn: dict, perms=()):
        self.ip = dev.ip
        self.username = dev.username
        self.password = dev.password
        self.perms = frozenset(perms)
        self.timeout = conn["request_timeout"]
        self.api_version = conn["api_version"]
        port = int(conn["https_port"])
        self.base = _https_base(dev.ip, port)
        self.s = requests.Session()
        self.s.verify = conn["verify_ssl"]
        # Ignore HTTPS_PROXY and other system proxies so internal switch traffic is not sent through a corporate proxy
        self.s.trust_env = bool(conn.get("use_proxy", False))
        self.prefix = ""
        self.csrf = None
        self.logged_in = False

    def _check_policy(self, method: str, path: str, params: dict | None):
        if method == "GET":
            return
        params = params or {}
        ok = False
        if method == "POST" and path in ("login", "logout"):
            ok = not params
        elif method == "POST" and path == "firmware" and PERM_UPLOAD in self.perms:
            ok = set(params) == {"image"} and params["image"] in PARTITIONS
        elif method == "PUT" and path == "firmware" and PERM_UPLOAD in self.perms:
            ok = set(params) <= {"image", "from", "vrf"} and params.get("image") in PARTITIONS and "from" in params
        elif method == "PUT" and path == "fullconfigs/startup-config" and PERM_SAVE in self.perms:
            ok = params == {"from": f"{self.prefix}/fullconfigs/running-config"}
        elif method == "POST" and path == "boot" and PERM_BOOT in self.perms:
            ok = set(params) == {"image"} and params["image"] in PARTITIONS
        if not ok:
            raise PolicyError(f"policy block: this step may not {method} {path} {params}")

    def request(self, method: str, path: str, params: dict | None = None, **kw) -> requests.Response:
        self._check_policy(method, path, params)
        headers = kw.pop("headers", {}) or {}
        if self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        return self.s.request(method, f"{self.base}{self.prefix}/{path}", params=params,
                              headers=headers, timeout=kw.pop("timeout", self.timeout), **kw)

    def _api_prefixes(self) -> list[str]:
        if self.api_version and self.api_version != "auto":
            return [f"/rest/{self.api_version}"]
        r = self.s.get(f"{self.base}/rest", timeout=self.timeout)
        if r.status_code == 200:
            try:
                latest = r.json().get("latest") or {}
                prefix = latest.get("prefix") or (f"/rest/{latest['version']}" if latest.get("version") else "")
                prefix = prefix.rstrip("/")
                if prefix:
                    return [prefix]
            except (ValueError, AttributeError):
                pass
        elif r.status_code not in (401, 403, 404):
            raise StepError(f"REST is not ready: GET /rest returned HTTP {r.status_code}")
        return [f"/rest/{v}" for v in API_CANDIDATES]

    def login(self):
        r = None
        for prefix in self._api_prefixes():
            self.prefix = prefix
            r = self.request("POST", "login", data={"username": self.username, "password": self.password},
                             headers={"x-use-csrf-token": "true"})
            if r.status_code != 404:
                break
        if r is None or r.status_code == 404:
            raise StepError("REST unavailable: no supported API version (check that https-server is enabled)")
        if r.status_code == 401:
            raise AuthError("REST login failed (HTTP 401): bad credentials, or https-server auth does not accept this account")
        if r.status_code == 403:
            raise LoginHttpError("REST login rejected (HTTP 403): the account is not an administrator, or the session table is full")
        if r.status_code != 200:
            raise LoginHttpError(f"REST login failed: HTTP {r.status_code} {r.text[:200]}")
        self.csrf = r.headers.get("X-Csrf-Token")
        self.logged_in = True

    def logout(self):
        if not self.logged_in:
            return
        try:
            self.request("POST", "logout", timeout=10)
        except requests.RequestException:
            pass
        self.logged_in = False

    def relogin(self):
        """
        Log in again. This is a new RADIUS login, the same as login().
        get_json() does not call this. A retry loop must not call it either:
        each call is another RADIUS authentication and would sit outside the STEP 2 / STEP 3 counters.
        """
        self.logged_in = False
        self.csrf = None
        self.s.cookies.clear()
        self.login()

    def get_json(self, path: str, params: dict | None = None):
        """
        GET one REST resource.
        HTTP 401 raises AuthError and does not call relogin(). One 401 is one authentication failure.
        STEP 2 counts it toward 2 failures per device. STEP 3 counts it toward max_auth_failures.
        """
        r = self.request("GET", path, params=params)
        if r.status_code == 401:
            raise AuthError(f"GET {path} returned HTTP 401. No relogin was sent; this is one REST authentication failure")
        if r.status_code != 200:
            raise StepError(f"GET {path} failed: HTTP {r.status_code} {r.text[:200]}")
        return r.json()

    def __enter__(self):
        self.login()
        return self

    def __exit__(self, *exc):
        self.logout()
        self.s.close()
