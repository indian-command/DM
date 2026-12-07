"""Vercel Python serverless function for /api/analyze."""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from password_checker import analyze_password  # noqa: E402


class handler(BaseHTTPRequestHandler):
    """Vercel serverless request handler."""

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8")) if raw else {}
            password = str(data.get("password", ""))
            min_length = max(1, min(int(data.get("min_length", 8)), 128))
        except (ValueError, json.JSONDecodeError) as exc:
            body = json.dumps({"error": str(exc)}).encode("utf-8")
            self.send_response(400)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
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

        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
