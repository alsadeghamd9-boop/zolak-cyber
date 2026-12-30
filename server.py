#!/usr/bin/env python3
"""Zolak cyber tools runner (authorized security checks only).

Runs real tools (nmap, whatweb, nikto, sqlmap) on a target URL after the
caller has confirmed ownership/permission. Protected by a bearer token.
"""
import json
import os
import re
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

TOKEN = os.environ.get("CYBER_TOKEN", "").strip()
PORT = int(os.environ.get("PORT", "10000"))
MAX_BODY = 64 * 1024
RATE_WINDOW = 30.0
_last_run = {}
_rate_lock = threading.Lock()

PRIVATE_V4 = [
    (0, 8), (10, 8), (100, 64, 10), (127, 8), (169, 254), (172, 16, 12),
    (192, 0, 16), (192, 168, 16), (198, 18, 15), (224, 0, 4), (240, 0, 4),
]


def is_private_ip(ip):
    try:
        parts = [int(x) for x in ip.split(".")]
    except Exception:
        return True  # IPv6 or odd: block by default unless resolved public v4
    a, b = parts[0], parts[1]
    if a in (0, 10, 127):
        return True
    if a == 169 and b == 254:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    if a == 192 and b == 0:
        return True
    if a == 198 and b in (18, 19):
        return True
    if a >= 224:
        return True
    return False


BLOCKED_HOST = re.compile(r"(^localhost$|\.localhost$|\.local$|\.internal$|\.home\.arpa$|^metadata$)", re.I)


def validate_url(raw):
    raw = str(raw or "").strip()[:2000]
    if not raw:
        return None, "الرابط فارغ."
    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I):
        raw = "https://" + raw
    try:
        u = urlparse(raw)
    except Exception:
        return None, "الرابط غير صحيح."
    if u.scheme not in ("http", "https"):
        return None, "المسموح بس روابط HTTP أو HTTPS."
    if not u.hostname:
        return None, "الرابط غير صحيح."
    host = u.hostname.lower().strip("[]")
    if BLOCKED_HOST.search(host):
        return None, "العناوين المحلية والشبكات الداخلية ممنوعة."
    try:
        infos = socket.getaddrinfo(host, u.port or (443 if u.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except Exception:
        return None, "ما قدرنا نحل اسم الموقع (DNS)."
    addrs = list({i[4][0] for i in infos})
    if not addrs:
        return None, "ما قدرنا نحل اسم الموقع (DNS)."
    for ip in addrs:
        if ":" in ip or is_private_ip(ip):
            if ":" in ip:
                # allow public IPv6 only if not link-local/unique-local
                low = ip.lower()
                if low.startswith(("fe80", "fc", "fd", "::1", "::")):
                    return None, "العناوين المحلية والشبكات الداخلية ممنوعة."
            else:
                return None, "العناوين المحلية والشبكات الداخلية ممنوعة."
    return u.geturl(), None


def run_cmd(cmd, timeout):
    started = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
        return {"ok": p.returncode == 0, "timedOut": False, "exitCode": p.returncode,
                "output": out.strip()[:12000], "durationMs": int((time.time() - started) * 1000)}
    except subprocess.TimeoutExpired as e:
        out = ""
        if e.stdout:
            out += e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else str(e.stdout)
        if e.stderr:
            out += (e.stderr.decode("utf-8", "replace") if isinstance(e.stderr, bytes) else str(e.stderr))
        return {"ok": False, "timedOut": True, "exitCode": None,
                "output": out.strip()[:12000], "durationMs": int((time.time() - started) * 1000)}
    except FileNotFoundError:
        return {"ok": False, "timedOut": False, "exitCode": None, "output": "الأداة غير مثبتة في السيرفر.", "durationMs": 0}
    except Exception as e:
        return {"ok": False, "timedOut": False, "exitCode": None, "output": "خطأ: " + str(e)[:300], "durationMs": 0}


def scan(url, actions):
    results = {}
    u = urlparse(url)
    host = u.hostname
    base = f"{u.scheme}://{u.netloc}"

    if "nmap" in actions:
        results["nmap"] = run_cmd(
            ["nmap", "-Pn", "-T4", "-sT", "--top-ports", "100", "--host-timeout", "25s", host],
            timeout=30,
        )
    if "whatweb" in actions:
        results["whatweb"] = run_cmd(
            ["whatweb", "-a", "1", "--no-errors", "--color=never", url],
            timeout=25,
        )
    if "nikto" in actions:
        results["nikto"] = run_cmd(
            ["nikto", "-h", base, "-nointeractive", "-maxtime", "25s", "-timeout", "5"],
            timeout=35,
        )
    if "sqlmap" in actions:
        if "?" not in url:
            results["sqlmap"] = {"ok": False, "timedOut": False, "exitCode": None,
                                 "output": "sqlmap يحتاج رابط فيه باراميتر (مثلاً https://site.com/page?id=1).", "durationMs": 0}
        else:
            results["sqlmap"] = run_cmd(
                ["sqlmap", "-u", url, "--batch", "--smart", "--level=1", "--risk=1",
                 "--timeout=8", "--retries=0", "--output-dir=/tmp/sqlmap", "--flush-session"],
                timeout=45,
            )
    if "headers" in actions:
        results["curl"] = run_cmd(
            ["curl", "-sS", "-I", "-L", "--max-time", "15", "-A", "ZolakSecurityCheck/1.0", url],
            timeout=20,
        )
    return results


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def _authorized(self):
        if not TOKEN:
            return False
        auth = self.headers.get("Authorization", "")
        return auth == "Bearer " + TOKEN

    def do_GET(self):
        if self.path.startswith("/health"):
            return self._send(200, {"ok": True, "service": "zolak-cyber",
                                    "tools": ["nmap", "whatweb", "nikto", "sqlmap", "curl"]})
        return self._send(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        if not self.path.startswith("/scan"):
            return self._send(404, {"ok": False, "error": "not_found"})
        if not self._authorized():
            return self._send(401, {"ok": False, "error": "unauthorized"})
        try:
            ln = int(self.headers.get("Content-Length", "0"))
        except Exception:
            ln = 0
        if ln <= 0 or ln > MAX_BODY:
            return self._send(400, {"ok": False, "error": "bad_body"})
        try:
            body = json.loads(self.rfile.read(ln).decode("utf-8"))
        except Exception:
            return self._send(400, {"ok": False, "error": "invalid_json"})
        if body.get("authorized") is not True:
            return self._send(403, {"ok": False, "error": "permission_required",
                                    "message": "لازم تأكيد الإذن (authorized: true)."})
        url, err = validate_url(body.get("url"))
        if err:
            return self._send(400, {"ok": False, "error": "invalid_url", "message": err})

        allowed = ["nmap", "whatweb", "nikto", "sqlmap", "headers"]
        req_actions = body.get("actions")
        if isinstance(req_actions, list) and req_actions:
            actions = [a for a in req_actions if a in allowed]
        else:
            actions = ["nmap", "whatweb", "headers"]
        if not actions:
            return self._send(400, {"ok": False, "error": "no_actions"})

        key = str(body.get("uid") or self.client_address[0])[:80]
        now = time.time()
        with _rate_lock:
            prev = _last_run.get(key, 0)
            if now - prev < RATE_WINDOW:
                wait = int(RATE_WINDOW - (now - prev)) + 1
                return self._send(429, {"ok": False, "error": "rate_limited", "retryAfterSec": wait})
            _last_run[key] = now
            if len(_last_run) > 5000:
                for k, t in list(_last_run.items()):
                    if now - t > RATE_WINDOW:
                        _last_run.pop(k, None)

        started = time.time()
        try:
            results = scan(url, actions)
            return self._send(200, {"ok": True, "url": url, "actions": actions, "results": results,
                                    "durationMs": int((time.time() - started) * 1000),
                                    "note": "فحص مصرح به فقط. النتائج من أدوات حقيقية على السيرفر."})
        except Exception as e:
            return self._send(500, {"ok": False, "error": "scan_failed", "message": str(e)[:300]})


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.serve_forever()
