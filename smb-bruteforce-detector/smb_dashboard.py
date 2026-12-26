#!/usr/bin/env python3
"""Local browser dashboard for the existing SMB detector; Python standard library only."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
from pathlib import Path
import secrets
import sys
import threading
import webbrowser

import smb_bruteforce_detector as detector

ROOT = Path(__file__).resolve().parent
MAX_CSV_BYTES = 5 * 1024 * 1024
MAX_REQUEST_BYTES = 12 * 1024 * 1024
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "application/javascript; charset=utf-8"),
}
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"


class InputError(ValueError):
    """The request is not a valid scan configuration."""


def integer(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise InputError(f"{name} must be an integer from {minimum} to {maximum}.")
    return value


def run_scan(request):
    """Collect data and reuse the original detector's filtering and correlation."""
    if not isinstance(request, dict):
        raise InputError("Expected a JSON object.")
    mode = request.get("mode")
    threshold = integer(request.get("threshold", 3), "Threshold", 1, 10000)
    window = request.get("window")
    if window is not None:
        window = integer(window, "Activity window", 1, 525600)
    max_events = integer(request.get("max_events", 200), "Live event limit", 1, 10000)

    if mode == "sample":
        events = detector.load_failed_logins_csv(str(ROOT / "sample_failed_logons.csv"))
        source = "Bundled sample · synthetic events"
    elif mode == "csv":
        csv_text = request.get("csv")
        if not isinstance(csv_text, str):
            raise InputError("Choose a CSV file first.")
        if len(csv_text.encode("utf-8")) > MAX_CSV_BYTES:
            raise InputError("CSV files must be at most 5 MiB.")
        events = detector._parse_csv_text(csv_text.removeprefix("\ufeff"))
        source = "Imported CSV"
    elif mode == "live":
        if not detector.check_admin():
            raise detector.LogCollectionError(
                "Live mode requires Windows and an administrator PowerShell session. "
                "Restart the dashboard elevated, or use the sample/CSV mode."
            )
        events = detector.fetch_failed_logins_live(max_events)
        source = "Local Windows Security log · Event 4625"
    else:
        raise InputError("Select sample, CSV or live mode.")

    analyzed = detector.filter_events(events, window)
    findings = detector.detect_brute_force(analyzed, threshold)
    ips = Counter(item["source_ip"] for item in analyzed)
    accounts = {item["account"] for item in analyzed}
    types = Counter(item["logon_type"] for item in events)
    return {
        "status": "alert" if findings else "clear",
        "exit_code": 2 if findings else 0,
        "mode": mode,
        "source": source,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "threshold": threshold,
        "window": window,
        "max_events": max_events if mode == "live" else None,
        "collected": len(events),
        "analyzed": len(analyzed),
        "unique_ips": len(ips),
        "unique_accounts": len(accounts),
        "findings": findings,
        "top_ips": [{"ip": ip, "count": count} for ip, count in ips.most_common(5)],
        "logon_types": dict(types),
        "events": analyzed,
    }


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port=8765):
        super().__init__(("127.0.0.1", port), DashboardHandler)
        self.token = secrets.token_hex(32)
        self.scan_lock = threading.Lock()
        self.origin = f"http://127.0.0.1:{self.server_port}"


class DashboardHandler(BaseHTTPRequestHandler):
    """Serve a small fixed allowlist; no file browsing or external requests."""
    server_version = "SMBDashboard"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(45)

    def log_message(self, *args):
        # Prevent printing potentially sensitive event content or requests.
        pass

    def send_bytes(self, status, content, mime):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(content)

    def reply(self, status, obj):
        self.send_bytes(status, json.dumps(obj, ensure_ascii=True).encode(), "application/json")

    def valid_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def do_GET(self):
        if not self.valid_host():
            self.reply(403, {"error": "Invalid local host."})
            return
        if self.path == "/api/info":
            self.reply(200, {"live_available": detector.check_admin(), "max_csv_bytes": MAX_CSV_BYTES})
            return
        if self.path not in STATIC:
            self.reply(404, {"error": "Not found."})
            return
        name, mime = STATIC[self.path]
        content = (ROOT / "dashboard" / name).read_bytes()
        if self.path == "/":
            content = content.replace(b"__SCAN_TOKEN__", self.server.token.encode())
        self.send_bytes(200, content, mime)

    def do_POST(self):
        if not self.valid_host() or self.headers.get("Origin") != self.server.origin:
            self.reply(403, {"error": "Only the local dashboard can start a scan."})
            return
        if self.path != "/api/scan":
            self.reply(404, {"error": "Not found."})
            return
        if not hmac.compare_digest(self.headers.get("X-Scan-Token", "").encode("utf-8"), self.server.token.encode("ascii")):
            self.reply(403, {"error": "Invalid scan token. Refresh the dashboard."})
            return
        if self.headers.get_content_type() != "application/json":
            self.reply(415, {"error": "Expected JSON."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if not 0 < length <= MAX_REQUEST_BYTES:
            self.reply(413, {"error": "Scan request is empty or too large."})
            return
        if not self.server.scan_lock.acquire(blocking=False):
            self.reply(409, {"error": "Another scan is running. Try again shortly."})
            return
        try:
            try:
                request = json.loads(self.rfile.read(length))
                report = run_scan(request)
            except (InputError, UnicodeError, json.JSONDecodeError) as exc:
                self.reply(400, {"error": f"Invalid scan input: {exc}", "status": "error"})
                return
            except detector.LogCollectionError as exc:
                self.reply(422, {"error": str(exc), "status": "error", "exit_code": 1})
                return
            except (OSError, TimeoutError):
                self.reply(500, {"error": "Local read failed.", "status": "error", "exit_code": 1})
                return
            self.reply(200, report)
        finally:
            self.server.scan_lock.release()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765, help="loopback port (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")
    try:
        server = DashboardServer(args.port)
    except OSError as exc:
        print(f"Cannot start local dashboard: {exc}", file=sys.stderr)
        return 1
    with server:
        print(f"SMB dashboard: {server.origin}\nPress Ctrl+C to stop. No external services are used.", flush=True)
        if not args.no_browser and not detector.check_admin():
            webbrowser.open(server.origin)
        elif not args.no_browser:
            print("Running elevated: open the address in your normal browser.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
