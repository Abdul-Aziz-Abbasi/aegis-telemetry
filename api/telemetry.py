import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler

MAX_SKEW_MS = 30_000


def _sb_request(method: str, path: str, payload=None):
    base_url = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
    key = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    if not base_url or not key:
        raise RuntimeError("Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY")

    url = f"{base_url}/rest/v1{path}"
    headers = {
        "apikey": key,
        "User-Agent": "AegisTelemetry-Server/1.0",
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }
    if not key.startswith("sb_"):
        headers["Authorization"] = f"Bearer {key}"

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = resp.read().decode("utf-8")
        return json.loads(body) if body else None


def _verify_hmac(canonical: str, signature: str, secret: str) -> bool:
    if not secret or not signature:
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected.lower(), str(signature).strip().lower())


def _append_audit(audit_type: str, msg: str):
    _sb_request("POST", "/telemetry_audit", {"type": audit_type, "msg": msg})


def _get_state() -> dict:
    rows = _sb_request("GET", "/telemetry_state?id=eq.1&select=*") or []
    audit = _sb_request("GET", "/telemetry_audit?select=ts,type,msg&order=id.desc&limit=35") or []
    row = rows[0] if rows else {
        "policy": "permissive",
        "latest": None,
        "accepted": 0,
        "blocked": 0,
    }
    return {
        "policy": row.get("policy", "permissive"),
        "latest": row.get("latest"),
        "counts": {
            "accepted": row.get("accepted", 0),
            "blocked": row.get("blocked", 0),
        },
        "audit": audit,
    }


class handler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, obj: dict):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def do_GET(self):
        try:
            self._send_json(200, _get_state())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            self._send_json(500, {"error": f"HTTP Error {exc.code}: {exc.reason}", "detail": detail})
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})

    def do_PATCH(self):
        try:
            body = self._read_json()
            next_policy = body.get("policy")
            if next_policy not in ("permissive", "enforcing"):
                self._send_json(400, {"error": "Invalid policy"})
                return
            now_iso = datetime.now(timezone.utc).isoformat()
            _sb_request("PATCH", "/telemetry_state?id=eq.1", {
                "policy": next_policy,
                "updated_at": now_iso,
            })
            _append_audit("policy", f"Policy -> {next_policy.upper()}")
            self._send_json(200, _get_state())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            self._send_json(500, {"error": f"HTTP Error {exc.code}: {exc.reason}", "detail": detail})
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})

    def do_POST(self):
        try:
            body = self._read_json()
            temp = body.get("temp")
            hum = body.get("hum")
            origin = str(body.get("origin") or "unknown")
            timestamp = body.get("timestamp")
            signature = str(body.get("signature") or "")

            if (
                not isinstance(temp, (int, float))
                or not isinstance(hum, (int, float))
                or not isinstance(timestamp, (int, float))
            ):
                self._send_json(400, {"error": "temp, hum, and timestamp must be numbers"})
                return

            rows = _sb_request("GET", "/telemetry_state?id=eq.1&select=*") or []
            current = rows[0] if rows else {"policy": "permissive", "accepted": 0, "blocked": 0}

            canonical = f"{origin}|{float(temp):.2f}|{float(hum):.2f}|{int(timestamp)}"
            secret = os.environ.get("TELEMETRY_SECRET", "")
            now_ms = int(time.time() * 1000)
            skew_ok = abs(now_ms - int(timestamp)) <= MAX_SKEW_MS
            sig_ok = _verify_hmac(canonical, signature, secret)

            if current.get("policy") == "enforcing" and (not skew_ok or not sig_ok):
                next_blocked = int(current.get("blocked") or 0) + 1
                _sb_request("PATCH", "/telemetry_state?id=eq.1", {
                    "blocked": next_blocked,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                })
                reason = "bad-hmac" if not sig_ok else "stale-ts"
                _append_audit("block", f"DROP {origin} {float(temp):.1f}C ({reason})")
                self._send_json(401, {"ok": False, "error": "Rejected by policy"})
                return

            latest = {
                "temp": float(temp),
                "hum": float(hum),
                "origin": origin,
                "timestamp": int(timestamp),
                "verified": bool(sig_ok and skew_ok),
            }
            next_accepted = int(current.get("accepted") or 0) + 1
            _sb_request("PATCH", "/telemetry_state?id=eq.1", {
                "latest": latest,
                "accepted": next_accepted,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            })
            _append_audit("ok", f"OK {float(temp):.1f}C RH {float(hum):.0f}% ({origin})")
            self._send_json(200, {"ok": True, "latest": latest})
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            self._send_json(500, {"error": f"HTTP Error {exc.code}: {exc.reason}", "detail": detail})
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})
