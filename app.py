"""ScamShield — Fake Message & URL Scanner Web Application.

Runs out of the box using Python's standard library (zero required pip installs).
Start with:
    python app.py
Then open http://127.0.0.1:5000 in your browser.
"""

from __future__ import annotations

import json
import mimetypes
import os
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from database import ScanDatabase
from message_scanner import scan_message
from url_scanner import scan_url

BASE_DIR = Path(__file__).resolve().parent
ALLOWED_ASSETS = {"styles.css", "app.js", "scamshield-offline.html"}
MAX_BODY_BYTES = 128 * 1024  # 128 KB max JSON request payload


class ScamShieldHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the web UI, static assets, and JSON REST API."""

    server_version = "ScamShield/1.0"
    db: ScanDatabase

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        print(f"[{self.address_string()}] {format % args}")

    # ------------------------------------------------------------------
    # Response helpers
    # ------------------------------------------------------------------
    def _set_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'",
        )

    def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._set_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path, content_type: str | None = None) -> None:
        try:
            data = path.read_bytes()
        except OSError:
            self._send_json({"error": "File not found."}, status=HTTPStatus.NOT_FOUND)
            return

        mime = content_type or mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        if mime.startswith("text/") or mime in ("application/javascript", "application/json"):
            mime = f"{mime}; charset=utf-8"

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self._set_security_headers()
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return {}
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Request body is too large.")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid JSON request body.") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON payload must be an object.")
        return parsed

    # ------------------------------------------------------------------
    # Route dispatch
    # ------------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            self._send_file(BASE_DIR / "index.html", "text/html")
            return

        asset = path.lstrip("/")
        if asset.startswith("static/"):
            asset = asset[len("static/"):]
        if asset in ALLOWED_ASSETS:
            target = (BASE_DIR / asset).resolve()
            if target.is_file() and target.parent == BASE_DIR.resolve():
                self._send_file(target)
                return
        if path.startswith("/static/"):
            self._send_json({"error": "Asset not found."}, status=HTTPStatus.NOT_FOUND)
            return

        if path == "/api/health":
            self._send_json({"status": "ok", "service": "ScamShield (Message & URL)"})
            return

        if path == "/api/stats":
            self._send_json({"stats": self.db.get_stats()})
            return

        if path == "/api/history":
            params = parse_qs(parsed.query)
            scan_type = (params.get("type") or [None])[0]
            try:
                limit = int((params.get("limit") or ["50"])[0])
            except ValueError:
                limit = 50
            items = self.db.list_scans(scan_type=scan_type, limit=limit)
            self._send_json({"items": items, "stats": self.db.get_stats()})
            return

        self._send_json({"error": "Route not found."}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        try:
            if path == "/api/scan/message":
                message = str(body.get("message", ""))
                sender = str(body.get("sender", ""))
                result = scan_message(message, sender=sender)
                result["id"] = self.db.save_scan(result)
                self._send_json({"result": result, "stats": self.db.get_stats()})
                return

            if path == "/api/scan/url":
                url = str(body.get("url", ""))
                check_live = bool(body.get("check_live", False))
                result = scan_url(url, check_live=check_live)
                result["id"] = self.db.save_scan(result)
                self._send_json({"result": result, "stats": self.db.get_stats()})
                return

            if path == "/api/scan/all":
                results: list[dict[str, Any]] = []
                msg = str(body.get("message", "")).strip()
                sender = str(body.get("sender", "")).strip()
                url = str(body.get("url", "")).strip()
                check_live = bool(body.get("check_live", False))
                if not any((msg, url)):
                    raise ValueError("Enter at least a message or a URL to scan.")
                if msg:
                    r = scan_message(msg, sender=sender)
                    r["id"] = self.db.save_scan(r)
                    results.append(r)
                if url:
                    r = scan_url(url, check_live=check_live)
                    r["id"] = self.db.save_scan(r)
                    results.append(r)
                self._send_json({"results": results, "stats": self.db.get_stats()})
                return
        except ValueError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return
        except Exception as exc:  # pragma: no cover - defensive guard
            self._send_json({"error": f"Scan failed: {exc}"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        self._send_json({"error": "Route not found."}, status=HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/history":
            removed = self.db.clear_history()
            self._send_json({"deleted": removed, "stats": self.db.get_stats()})
            return

        match = re.fullmatch(r"/api/history/(\d+)", path)
        if match:
            deleted = self.db.delete_scan(int(match.group(1)))
            if not deleted:
                self._send_json({"error": "Scan record not found."}, status=HTTPStatus.NOT_FOUND)
                return
            self._send_json({"deleted": 1, "stats": self.db.get_stats()})
            return

        self._send_json({"error": "Route not found."}, status=HTTPStatus.NOT_FOUND)


def create_server(host: str = "127.0.0.1", port: int = 5000, db_path: Path | str | None = None) -> ThreadingHTTPServer:
    """Create and configure a ThreadingHTTPServer instance."""
    db = ScanDatabase(db_path) if db_path else ScanDatabase()

    class BoundHandler(ScamShieldHandler):
        pass

    BoundHandler.db = db
    return ThreadingHTTPServer((host, port), BoundHandler)


def main() -> None:
    host = os.environ.get("SCAMSHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("SCAMSHIELD_PORT", "5000"))
    server = create_server(host, port)
    print(f"ScamShield (Message & URL) running at http://{host}:{port}")
    print("Press Ctrl+C to stop the server.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down ScamShield...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
