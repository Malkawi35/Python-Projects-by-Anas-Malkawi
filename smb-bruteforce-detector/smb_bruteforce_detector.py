#!/usr/bin/env python3
"""
SMB Brute-Force Detection Tool
==============================

Parses Windows Security Event Logs for failed network logons (Event ID 4625,
logon type 3 — the type SMB authentication uses) and flags brute-force patterns:

  * one source IP failing against many distinct accounts  (spray / credential stuffing)
  * one account failing from many distinct source IPs      (targeted brute force)

Two modes:
  * Live  (default): reads the local Security log via PowerShell. Windows + admin.
  * Offline (--csv): analyzes a CSV export, so the logic can be reviewed and
    demoed on any OS. A sample file is included: sample_failed_logons.csv

Examples
--------
  python smb_bruteforce_detector.py                       # live, default thresholds
  python smb_bruteforce_detector.py --csv sample_failed_logons.csv
  python smb_bruteforce_detector.py --threshold 5 --window 10

Exit codes: 0 = successful scan without findings; 1 = collection failure;
2 = suspicious patterns detected (also used by argparse for invalid arguments).
"""

import argparse
import csv
import io
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta

ASCII_ART = r"""
╔════════════════════════════════════════════════════════╗
║           ███████╗███╗   ███╗██████╗                   ║
║           ██╔════╝████╗ ████║██╔══██╗                  ║
║           ███████╗██╔████╔██║██████╔╝                  ║
║           ╚════██║██║╚██╔╝██║██╔══██╗                  ║
║           ███████║██║ ╚═╝ ██║██████╔╝                  ║
║           ╚══════╝╚═╝     ╚═╝╚═════╝                   ║
║     Brute-Force Detection — SMB Authentication Logs    ║
╚════════════════════════════════════════════════════════╝
"""

# Event 4625 logon types that correspond to SMB / network authentication.
NETWORK_LOGON_TYPES = {"3"}


class LogCollectionError(Exception):
    """The log source could not be read or its output could not be parsed."""


def check_admin() -> bool:
    """Return True if running with Windows admin rights (always False off-Windows)."""
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def fetch_failed_logins_live(max_events: int) -> list[dict]:
    """Pull failed network logons from the local Windows Security log via PowerShell."""
    powershell_cmd = f"""
    $ErrorActionPreference = 'Stop'
    try {{
        try {{
            $events = @(Get-WinEvent -FilterHashtable @{{LogName='Security';ID=4625}} -MaxEvents {max_events})
        }} catch {{
            if ($_.FullyQualifiedErrorId -eq 'NoMatchingEventsFound,Microsoft.Windows.Commands.GetWinEventCommand') {{
                $events = @()
            }} else {{
                throw
            }}
        }}
        if ($events.Count -eq 0) {{
            Write-Output '"TimeCreated","Account","SourceIP","LogonType"'
        }} else {{
            $events |
            Select-Object TimeCreated,
                @{{Name='Account';Expression={{$_.Properties[5].Value}}}},
                @{{Name='SourceIP';Expression={{$_.Properties[19].Value}}}},
                @{{Name='LogonType';Expression={{$_.Properties[10].Value}}}} |
            ConvertTo-Csv -NoTypeInformation
        }}
        exit 0
    }} catch {{
        [Console]::Error.WriteLine($_.ToString())
        exit 1
    }}
    """
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", powershell_cmd],
            capture_output=True, text=True, timeout=30,
        )
    except FileNotFoundError as exc:
        raise LogCollectionError("PowerShell not found — this mode requires Windows. Try --csv instead.") from exc
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise LogCollectionError(f"Error retrieving logs: {exc}") from exc
    # Do not scan partial stdout, even if PowerShell returned a success status.
    if result.returncode != 0 or result.stderr.strip():
        detail = result.stderr.strip() or "no diagnostic output"
        raise LogCollectionError(f"PowerShell log retrieval failed (exit {result.returncode}): {detail}")
    return _parse_csv_text(result.stdout)


def load_failed_logins_csv(path: str) -> list[dict]:
    """Load failed logons from a CSV export (offline mode)."""
    try:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            return _parse_csv_text(fh.read())
    except (OSError, UnicodeError) as exc:
        raise LogCollectionError(f"Cannot read CSV file {path}: {exc}") from exc


def _parse_csv_text(text: str) -> list[dict]:
    """Normalize CSV text (from PowerShell or a file) into a list of event dicts."""
    try:
        return _parse_csv_rows(text)
    except csv.Error as exc:
        raise LogCollectionError(f"Invalid CSV data: {exc}") from exc


def _parse_csv_rows(text: str) -> list[dict]:
    rows: list[dict] = []
    reader = csv.DictReader(io.StringIO(text.strip()), strict=True)
    headers = [(h or "").strip().lower() for h in (reader.fieldnames or [])]
    if not {"account", "sourceip"}.issubset(headers):
        raise LogCollectionError("Invalid CSV data: missing Account or SourceIP header")
    if len(set(headers)) != len(headers):
        raise LogCollectionError("Invalid CSV data: duplicate headers")
    for row in reader:
        if None in row or any(v is None for v in row.values()):
            raise LogCollectionError(f"Invalid CSV data: incomplete or extra fields on line {reader.line_num}")
        # Tolerate differing header casing/whitespace.
        norm = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        account = norm.get("account", "")
        source_ip = norm.get("sourceip", "")
        if not account or not source_ip or source_ip == "-":
            continue
        rows.append({
            "time": norm.get("timecreated", ""),
            "account": account,
            "source_ip": source_ip,
            "logon_type": norm.get("logontype", "3"),
        })
    return rows


def _parse_time(value: str) -> datetime | None:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def filter_events(events: list[dict], window_minutes: int | None) -> list[dict]:
    """Keep only SMB/network logons, optionally within the last `window_minutes`."""
    smb = [e for e in events if e["logon_type"] in NETWORK_LOGON_TYPES]
    if not window_minutes:
        return smb
    newest = max((t for e in smb if (t := _parse_time(e["time"]))), default=None)
    if newest is None:
        return smb  # timestamps unparseable; skip windowing rather than drop everything
    cutoff = newest - timedelta(minutes=window_minutes)
    windowed = []
    for e in smb:
        t = _parse_time(e["time"])
        if t is None or t >= cutoff:
            windowed.append(e)
    return windowed


def detect_brute_force(events: list[dict], threshold: int) -> list[dict]:
    """Flag IPs/accounts whose count of *distinct* counterparts meets the threshold."""
    ip_to_accounts: dict[str, set] = defaultdict(set)
    account_to_ips: dict[str, set] = defaultdict(set)

    for e in events:
        ip_to_accounts[e["source_ip"]].add(e["account"])
        account_to_ips[e["account"]].add(e["source_ip"])

    findings = []
    for source_ip, accounts in ip_to_accounts.items():
        if len(accounts) >= threshold:
            findings.append({
                "type": "IP_ATTACK", "indicator": source_ip,
                "count": len(accounts), "details": ", ".join(sorted(accounts)),
            })
    for account, ips in account_to_ips.items():
        if len(ips) >= threshold:
            findings.append({
                "type": "USER_ATTACK", "indicator": account,
                "count": len(ips), "details": ", ".join(sorted(ips)),
            })
    return sorted(findings, key=lambda f: f["count"], reverse=True)


def display_results(findings: list[dict], total: int, threshold: int) -> None:
    print("=" * 70)
    print("[*] SMB BRUTE-FORCE DETECTION REPORT")
    print("=" * 70)
    print(f"[*] SMB (network) failed-logon events analyzed: {total}")
    print(f"[*] Threshold: {threshold} distinct counterparts\n")

    if not findings:
        print("[✓] Status: CLEAR — no brute-force patterns detected")
        print("=" * 70)
        return

    print(f"[!] Status: ALERT — {len(findings)} suspicious pattern(s) detected!\n")
    for f in findings:
        if f["type"] == "IP_ATTACK":
            print(f"  [THREAT] Source IP {f['indicator']} failed against "
                  f"{f['count']} distinct accounts")
            print(f"           Accounts: {f['details']}\n")
        else:
            print(f"  [THREAT] Account '{f['indicator']}' failed from "
                  f"{f['count']} distinct source IPs")
            print(f"           Sources: {f['details']}\n")
    print("=" * 70)
    print("[!] RISK LEVEL: HIGH")
    print("[*] Recommend: enable account lockout, review affected accounts,")
    print("    and block/monitor the flagged source IPs.")
    print("=" * 70)


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Detect SMB brute-force attacks in Windows Event Logs.")
    p.add_argument("--csv", metavar="PATH",
                   help="analyze a CSV export instead of the live log (works on any OS)")
    p.add_argument("--threshold", type=int, default=3,
                   help="distinct accounts/IPs before flagging (default: 3)")
    p.add_argument("--window", type=int, default=None, metavar="MINUTES",
                   help="only consider events within the last N minutes of activity")
    p.add_argument("--max-events", type=int, default=200,
                   help="max events to pull in live mode (default: 200)")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    print(ASCII_ART)

    try:
        if args.csv:
            print(f"[*] Offline mode — reading {args.csv}\n")
            events = load_failed_logins_csv(args.csv)
        else:
            if not check_admin():
                print("[!] Live mode needs Windows administrator privileges.", file=sys.stderr)
                print("[*] Run elevated, or try: --csv sample_failed_logons.csv\n", file=sys.stderr)
                return 1
            print("[✓] Administrator privileges verified")
            print("[*] Scanning Security log for Event ID 4625 (failed logons)...\n")
            events = fetch_failed_logins_live(args.max_events)
    except LogCollectionError as exc:
        print(f"[!] Log collection failed: {exc}", file=sys.stderr)
        return 1

    if not events:
        print("[*] No failed-logon events to analyze.")
        return 0

    smb_events = filter_events(events, args.window)
    findings = detect_brute_force(smb_events, args.threshold)
    display_results(findings, len(smb_events), args.threshold)
    return 2 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
