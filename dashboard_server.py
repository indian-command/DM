"""Lightweight HTTP server for the Password Strength & Search-Space Dashboard."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from password_checker import analyze_password

BASE_DIR = Path(__file__).resolve().parent

STATIC_ROUTES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.html": ("index.html", "text/html; charset=utf-8"),
    "/report": ("report.html", "text/html; charset=utf-8"),
    "/report.html": ("report.html", "text/html; charset=utf-8"),
    "/REPORT.pdf": ("REPORT.pdf", "application/pdf"),
    "/REPORT.docx": (
        "REPORT.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
}


class DashboardHandler(BaseHTTPRequestHandler):
    """Serves the dashboard UI, report page, and JSON analysis API."""

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        route_path = self.path.split("?", 1)[0]
        if route_path in STATIC_ROUTES:
            filename, content_type = STATIC_ROUTES[route_path]
            target = BASE_DIR / filename
            if not target.exists():
                self.send_error(HTTPStatus.NOT_FOUND, f"{filename} not found")
                return
            content = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        if route_path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not found")

    def do_POST(self) -> None:
        if self.path != "/api/analyze":
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8")) if raw else {}
            password = str(data.get("password", ""))
            min_length = max(1, min(int(data.get("min_length", 8)), 128))
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        report = analyze_password(password, min_length=min_length)
        payload = asdict(report)
        payload["conditions"]["all_met"] = report.conditions.all_met
        payload["conditions"]["passed_count"] = report.conditions.passed_count

        ss = payload["search_space"]
        for key in ("exact_length_space", "cumulative_space", "inclusion_exclusion_space"):
            val = ss[key]
            ss[f"{key}_str"] = f"{val:,}" if val < 10**12 else f"{val:.3e}"
            ss[key] = str(val)

        self._send_json(HTTPStatus.OK, payload)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def run_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"Dashboard running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Password Strength Dashboard server.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
