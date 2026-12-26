"""Unit tests for the SMB brute-force detector. Run: python -m pytest  (or python test_...py)."""
import io
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import smb_bruteforce_detector as d


def _events(pairs, logon_type="3", t="2025-11-01 09:00:00"):
    return [{"time": t, "account": a, "source_ip": ip, "logon_type": logon_type}
            for a, ip in pairs]


def test_ip_spray_flagged():
    # One IP against 3 distinct accounts should trip the default threshold.
    events = _events([("a", "203.0.113.50"), ("b", "203.0.113.50"), ("c", "203.0.113.50")])
    findings = d.detect_brute_force(events, threshold=3)
    assert any(f["type"] == "IP_ATTACK" and f["count"] == 3 for f in findings)


def test_distinct_counting_not_volume():
    # 5 failures but only 2 distinct accounts -> below threshold 3 (regression guard:
    # the earlier version counted raw attempts and would have false-flagged this).
    events = _events([("a", "203.0.113.50")] * 4 + [("b", "203.0.113.50")])
    assert d.detect_brute_force(events, threshold=3) == []


def test_account_from_many_ips_flagged():
    events = _events([("admin", "198.51.100.7"), ("admin", "198.51.100.8"),
                      ("admin", "198.51.100.9")])
    findings = d.detect_brute_force(events, threshold=3)
    assert any(f["type"] == "USER_ATTACK" and f["indicator"] == "admin" for f in findings)


def test_non_network_logons_filtered_out():
    events = _events([("a", "1.1.1.1"), ("b", "1.1.1.1"), ("c", "1.1.1.1")], logon_type="2")
    assert d.filter_events(events, window_minutes=None) == []


def test_sample_csv_end_to_end():
    events = d.load_failed_logins_csv("sample_failed_logons.csv")
    smb = d.filter_events(events, window_minutes=None)
    findings = d.detect_brute_force(smb, threshold=3)
    kinds = {f["type"] for f in findings}
    assert "IP_ATTACK" in kinds    # 203.0.113.50 sprays several accounts
    assert "USER_ATTACK" in kinds  # administrator hit from several IPs


CSV_HEADER = "TimeCreated,Account,SourceIP,LogonType\n"
CSV_EVENT = CSV_HEADER + "2025-11-01 09:00:00,admin,192.0.2.1,3\n"


def _run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = d.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


def _assert_collection_failed(result, expected_message):
    code, stdout, stderr = result
    assert code == 1
    assert "Log collection failed" in stderr
    assert expected_message in stderr
    assert "No failed-logon events" not in stdout
    assert "Status: CLEAR" not in stdout
    assert "Status: ALERT" not in stdout


def test_missing_csv_is_collection_failure():
    with TemporaryDirectory() as tmp:
        result = _run_cli(["--csv", str(Path(tmp) / "missing.csv")])
    _assert_collection_failed(result, "Cannot read CSV file")


def test_csv_permission_error_is_collection_failure():
    with patch("builtins.open", side_effect=PermissionError("access denied")):
        _assert_collection_failed(_run_cli(["--csv", "denied.csv"]), "access denied")


def test_csv_bad_encoding_is_collection_failure():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "invalid.csv"
        path.write_bytes(b"\xff")
        _assert_collection_failed(_run_cli(["--csv", str(path)]), "Cannot read CSV file")


def test_invalid_csv_is_collection_failure():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "invalid.csv"
        for contents in ("", "unrelated,columns\nfoo,bar\n",
                         CSV_HEADER + '"unclosed', CSV_HEADER + "short,row\n",
                         CSV_HEADER + "time,admin,192.0.2.1,3,extra\n"):
            path.write_text(contents, encoding="utf-8")
            _assert_collection_failed(_run_cli(["--csv", str(path)]), "Invalid CSV data")


def test_header_only_csv_is_successful_empty_scan():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "empty.csv"
        path.write_text(CSV_HEADER, encoding="utf-8")
        code, stdout, stderr = _run_cli(["--csv", str(path)])
    assert code == 0 and not stderr
    assert "No failed-logon events" in stdout


def test_valid_csv_clear_and_alert_exit_codes():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "clear.csv"
        path.write_text(CSV_EVENT, encoding="utf-8")
        code, stdout, stderr = _run_cli(["--csv", str(path)])
    assert code == 0 and "Status: CLEAR" in stdout and not stderr
    code, stdout, stderr = _run_cli(["--csv", "sample_failed_logons.csv"])
    assert code == 2 and "Status: ALERT" in stdout and not stderr


def _live_cli(result=None, error=None):
    with patch.object(d, "check_admin", return_value=True), \
         patch.object(d.subprocess, "run", return_value=result, side_effect=error):
        return _run_cli([])


def test_missing_powershell_is_collection_failure():
    _assert_collection_failed(_live_cli(error=FileNotFoundError()), "PowerShell not found")


def test_powershell_timeout_is_collection_failure():
    error = subprocess.TimeoutExpired("powershell", 30)
    _assert_collection_failed(_live_cli(error=error), "timed out")


def test_powershell_launch_error_is_collection_failure():
    _assert_collection_failed(_live_cli(error=PermissionError("access denied")), "access denied")


def test_powershell_failed_exit_rejects_partial_csv():
    result = subprocess.CompletedProcess(["powershell"], 5, CSV_EVENT, "access denied")
    _assert_collection_failed(_live_cli(result), "exit 5")


def test_powershell_nonzero_without_stderr_is_collection_failure():
    result = subprocess.CompletedProcess(["powershell"], 1, "", "")
    _assert_collection_failed(_live_cli(result), "exit 1")


def test_powershell_stderr_rejects_partial_csv_even_on_exit_zero():
    result = subprocess.CompletedProcess(["powershell"], 0, CSV_EVENT, "read failed")
    _assert_collection_failed(_live_cli(result), "read failed")


def test_unexpected_empty_powershell_output_is_collection_failure():
    result = subprocess.CompletedProcess(["powershell"], 0, "", "")
    _assert_collection_failed(_live_cli(result), "Invalid CSV data")


def test_live_no_matching_events_is_successful():
    # The PowerShell no-match path emits a header-only CSV with exit 0.
    result = subprocess.CompletedProcess(["powershell"], 0, CSV_HEADER, "")
    with patch.object(d, "check_admin", return_value=True), \
         patch.object(d.subprocess, "run", return_value=result) as run:
        code, stdout, stderr = _run_cli([])
    assert code == 0 and not stderr
    assert "No failed-logon events" in stdout
    command = run.call_args.args[0][-1]
    assert "$ErrorActionPreference = 'Stop'" in command
    assert "NoMatchingEventsFound,Microsoft.Windows.Commands.GetWinEventCommand" in command


def test_live_valid_events_are_scanned():
    result = subprocess.CompletedProcess(["powershell"], 0, CSV_EVENT, "")
    code, stdout, stderr = _live_cli(result)
    assert code == 0 and "Status: CLEAR" in stdout and not stderr


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except AssertionError:
            failed += 1
            print(f"FAIL {fn.__name__}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
