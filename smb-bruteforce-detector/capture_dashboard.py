#!/usr/bin/env python3
"""Optional portfolio screenshot helper using an installed Edge/Chrome browser.

Only the bundled synthetic sample is shown; no administrator rights needed.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading

from smb_dashboard import DashboardServer, ROOT


def find_browser():
    for name in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        candidate = shutil.which(name)
        if candidate:
            return candidate
    for env in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            for path in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"):
                candidate = Path(base) / path
                if candidate.is_file():
                    return str(candidate)
    return None


def capture(browser, url, size, output, profile):
    arguments = [
        browser, "--headless=new", "--disable-gpu", "--no-first-run",
        "--no-default-browser-check", "--disable-background-networking",
        f"--user-data-dir={profile}", f"--window-size={size}",
        "--hide-scrollbars", "--virtual-time-budget=10000",
        f"--screenshot={output}", url,
    ]
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite: {output}")
    subprocess.run(arguments, check=True, timeout=60, stdout=subprocess.DEVNULL)
    if not output.is_file() or output.read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
        raise RuntimeError("Browser did not write a valid PNG.")
    print(f"Captured {output}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--browser", help="path to Edge or Chrome (if not detected automatically)")
    p.add_argument("--output", type=Path, default=ROOT / "docs", help="screenshot directory")
    args = p.parse_args()
    browser = args.browser or find_browser()
    if not browser:
        p.error("No Edge/Chrome executable found. Use --browser PATH or take screenshots manually.")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with DashboardServer(0) as server, tempfile.TemporaryDirectory(prefix="smb-capture-") as tmp:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            capture(browser, server.origin, "1440,1080", output / "dashboard-desktop.png", Path(tmp) / "desktop")
            capture(browser, server.origin, "480,1000", output / "dashboard-compact.png", Path(tmp) / "compact")
        finally:
            server.shutdown()
            worker.join(timeout=5)
    print("Open the PNGs and verify that the synthetic sample reports 9 network events and 2 findings.")


if __name__ == "__main__":
    main()
