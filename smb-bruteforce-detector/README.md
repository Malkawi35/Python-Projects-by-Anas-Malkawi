![Sentinel — SMB Brute-Force Detector. Anas Malkawi, cybersecurity portfolio.](docs/sentinel-cover.png)

# Sentinel · SMB Brute-Force Detector

[![Sentinel CI](https://github.com/Malkawi35/Python-Projects-by-Anas-Malkawi/actions/workflows/sentinel-ci.yml/badge.svg?branch=main)](https://github.com/Malkawi35/Python-Projects-by-Anas-Malkawi/actions/workflows/sentinel-ci.yml)

A defensive Python tool that correlates failed Windows network logons and surfaces
potential password-spray and brute-force patterns. Built for cybersecurity coursework
and portfolio demonstration. **No external services, dependencies or API keys.**

## Dashboard

Launch the local interface to analyze the bundled synthetic sample, import a CSV
export, or collect Windows Security log entries from an elevated session.

- Scan status, distinct event/account/source metrics and top source IP chart
- Expandable correlation findings and searchable, paginated event explorer
- Adjustable distinct-counterpart threshold, activity window and live event limit
- JSON report export; collection errors never appear as a clear scan
- Responsive dark interface. The server listens on loopback only.

![Actual sample scan metrics: eleven parsed records, nine network logons, five source IPs, two correlation findings. Illustrated summary, not a screenshot.](docs/sample-scan-summary.png)

The visual above illustrates the actual results from the included synthetic dataset
(default threshold 3, no time window). It is not a screenshot of the app.

### Quick start

Requires **Python 3.10 or newer**. From this project directory:

```powershell
python smb_dashboard.py
```

The dashboard starts at **http://127.0.0.1:8765** and automatically loads the synthetic
sample. Ctrl+C stops the server. Use `--port 8766` if the default port is busy.

| Source | How to use |
| --- | --- |
| Sample | No configuration or admin rights required; click Run detection |
| CSV file | Select a UTF-8 CSV export (maximum 5 MiB), then Run detection |
| Live Windows | Start PowerShell as administrator, run `python smb_dashboard.py --no-browser`, open the loopback address in your normal browser, select Live Windows and run detection |

CSV headers: `TimeCreated,Account,SourceIP,LogonType`. Account and SourceIP are
required; timestamps and logon type are interpreted by the existing CLI parser.
Only valid event records with usable accounts and source IPs are analyzed.
The dashboard uses the same existing filtering and detection functions as the CLI.

> The activity window is relative to the newest parseable event timestamp, not
> the current wall-clock time. If the engine cannot parse an event timestamp, it
> retains that record as in the original detector.

### Portfolio screenshots

Generate real screenshots on a PC with an installed Microsoft Edge or Chrome:

```powershell
python capture_dashboard.py
```

The optional helper captures a desktop and compact viewport using only the
bundled sample. It won't overwrite existing PNGs. Inspect the resulting
`docs/dashboard-desktop.png` and `docs/dashboard-compact.png` before committing.
Alternatively, launch the sample dashboard, wait for the results, and capture it
with Windows Snipping Tool. Never publish screenshots or exported reports
containing real usernames, source IPs, or private Security log details.

After generating and reviewing screenshots, embed them here with relative
Markdown image links. The included cover and sample illustration are ready now.

## What it detects

The detector looks at **Event ID 4625** failed logons of **logon type 3** (network
logons, including SMB; type 3 alone does not prove SMB) and flags either:

| Pattern | Rule |
| --- | --- |
| IP spray | One source IP fails against N or more **distinct accounts** |
| Account targeting | One account fails from N or more **distinct source IPs** |

Distinct counterparts, not raw attempt volume, determine findings. Repeated
failed password attempts involving the same IP and account do not inflate the
distinct count. Findings are correlations that merit investigation, not evidence
of compromise by themselves.

## Command-line interface (unchanged)

Offline CSV:

```powershell
python smb_bruteforce_detector.py --csv sample_failed_logons.csv
```

Live Windows Security log (administrator):

```powershell
python smb_bruteforce_detector.py --window 15 --threshold 5
```

| Argument | Meaning | Default |
| --- | --- | --- |
| `--csv PATH` | Analyze CSV instead of the live Security log | Live |
| `--threshold N` | Distinct accounts/IPs required for correlation | 3 |
| `--window MINUTES` | Window relative to the newest event | All |
| `--max-events N` | Maximum live events to retrieve | 200 |

| Exit code | Meaning |
| --- | --- |
| 0 | Successful scan, no findings |
| 1 | Collection failure or missing administrator rights |
| 2 | Suspicious patterns detected (argparse also uses 2 for invalid CLI arguments) |

Example sample findings:

```text
[!] Status: ALERT — 2 suspicious pattern(s) detected!
Source IP 203.0.113.50 failed against 4 distinct accounts
Account 'administrator' failed from 4 distinct source IPs
```

## Architecture

```text
                  ┌─ Bundled CSV sample
Browser dashboard ├─ Local UTF-8 CSV import
                  └─ Windows Security log
                          │
                  Loopback Python API
                          │
                Existing collection functions
                          │
                Existing network-logon filter
                          │
                Existing distinct-count detector
                          │
           Findings / events / JSON report
```

The local Python HTTP server uses an explicit loopback host, expected origin, a
per-process request token, fixed asset routes and no persistent scan storage.
These safeguards are designed for a single-user local development tool. **Do
not expose the server to a public network or treat it as an enterprise SIEM.**
Exported JSON files can contain sensitive data; handle them accordingly.

## Tests

```powershell
python test_smb_bruteforce_detector.py
python -m unittest -v test_smb_dashboard
```

- 20 existing detector tests: distinct counting, network-logon filtering,
  both correlation directions, sample analysis and error-handling regression tests.
- 19 new dashboard tests: engine parity, CSV and live-mode failure propagation,
  valid empty results, validation, API response codes and local request checks.

The dashboard tests simulate Windows log collection where necessary. Live
Security log access must still be validated on the target Windows machine;
browser rendering and the optional screenshot helper require an installed browser.

## Defensive context

This project demonstrates event collection, normalization, correlation and
failure-aware monitoring from first principles. In production, equivalent rules
would be deployed in a managed SIEM alongside authentication context, audit policy,
continuous collection, alert triage and security controls. Network logon type alone
cannot identify the exact protocol, and the detector does not cover every
possible brute-force pattern.

**Author:** Anas Malkawi — Cybersecurity portfolio
