# Windows Event Log — Offline Health & Triage Dashboard

[![CI](https://github.com/mariano-andres-horianski/windows-diagnostics/actions/workflows/ci.yml/badge.svg)](https://github.com/mariano-andres-horianski/windows-diagnostics/actions/workflows/ci.yml)

A lightweight, **read-only**, zero-dependency toolkit that scans your Windows Event Logs (`System`, `Application`, `Setup`) with Python, filters out well-known benign Windows chatter, prioritizes the errors and warnings that actually matter, and displays them in a standalone offline webpage (`index.html`).

> **Note:** This tool is strictly read-only. It never modifies Windows services, registry entries, or system settings.
> **Development context:** Built using an AI-assisted agentic workflow to solve a real day-to-day Windows diagnostics problem—turning noisy Event Viewer logs into compact, high-signal visual and CLI context.

---

## Quick Start

1. **Collect and analyze your Event Logs** (run from this folder):
   ```powershell
   python collect_events.py
   ```
   This generates:
   - `eventlog_report.json` — full structured JSON triage report.
   - `eventlog_data.js` — offline JS data bundle so `index.html` loads instantly via `file://` with no web server.

2. **Open the dashboard**:
   Double-click `index.html` in File Explorer (or open it in any modern browser).
   You can also click **Load JSON** or drag-and-drop any saved `.json` report onto the page to inspect snapshots from different days or machines.

3. **Try without Windows (macOS / Linux / Sample Preview)**:
   A sanitized synthetic snapshot is included in [`examples/sample_report.json`](./examples/sample_report.json). Serve the folder locally (e.g., `python -m http.server 8080`) or load `examples/sample_report.json` via **Load JSON**, or test the CLI offline:
   ```bash
   python collect_events.py --from-report examples/sample_report.json --stdout --format markdown
   ```

---

## Collector CLI Options

```text
python collect_events.py [--days 30] [--logs System Application Setup]
                         [--include-security] [--max-per-log 5000]
                         [--output eventlog_report.json] [--no-js-bundle]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--days` | `30` | Number of days back to scan. |
| `--logs` | `System Application Setup` | Windows Event Logs to read. |
| `--include-security` | off | Also attempt to read the `Security` log (requires an elevated/Administrator terminal; reports `access_denied` cleanly if not elevated). |
| `--max-per-log` | `5000` | Safety cap of most recent Warning/Error/Critical events read per log. |
| `--output` | `eventlog_report.json` | Output JSON path. |
| `--no-js-bundle` | off | Skip generating the companion `*_data.js` file. |

---

## How Triage & Noise Filtering Work

- **Grouped by Root Target:** Instead of flooding you with hundreds of duplicate rows, events are grouped by `(Log, Provider, Event ID, Level, Target)` — extracting the affected service name, crashing `.exe`, drive letter, or update package directly from Windows' structured event properties (locale-independent).
- **Noise Suppression (`rules.py`):** Well-known harmless Windows chatter (such as `DistributedCOM 10016`, low-volume `DNS Client 1014` sleep/wake timeouts, `Kernel-PnP 219`, `Time-Service 134/142`, and `ESENT 455/642`) is separated into the **Suppressed Noise** tab so it doesn't bury real problems.
- **Priority Scoring (0–100):** Combines Windows severity level (`Critical`, `Error`, `Warning`), curated domain impact rules (e.g., disk/NTFS/WHEA/Kernel-Power vs. routine background warnings), recency (`24h` / `7d`), frequency, and multi-day persistence.
- **Precision Timeframe Filtering:** Filter errors and warnings by quick presets (`15m`, `1h`, `24h`, `7d`), a **Custom Range** with exact date + minute pickers and duration helpers (`+5m`, `+15m`, `+30m`, `+1h`, `Full Day`), or by clicking any day bar in the 30-day timeline chart.
- **Plain-English Guidance:** Common hardware, driver, service, update, and crash events include plain-English summaries and read-only **What to Check** diagnostic hints.

---

## Project Files

- `collect_events.py` — Read-only PowerShell `Get-WinEvent` collector, analyzer, and JSON/JS exporter.
- `rules.py` — Curated noise rules, issue guidance, target extractors, and category classifiers (easy to customize).
- `index.html`, `styles.css`, `app.js` — 100% offline vanilla HTML/CSS/JS dashboard (dark/light theme, SVG charts, slide-over detail drawer, local `Acknowledge` state).
- `agent_tools.py` & `AGENTS.md` — Agent-oriented filtering, causal timeline, snapshot diffing, redaction, and CLI recipes.
- `sysinternals.py` — Optional read-only Microsoft Sysinternals (`autorunsc`, `sigcheck`, Sysmon log detection) enrichment and automated HTTPS downloader.

---

## Agent & Automation CLI

For coding agents or scripts that want compact, read-only diagnostics without overwriting the dashboard snapshot, pass `--stdout` (defaults to `compact-json` and skips disk writes unless `--output` is set). See [AGENTS.md](./AGENTS.md) for full recipes.

- **Query by timeframe / severity / provider:** `--last-minutes 30`, `--since`, `--until`, `--min-severity high`, `--provider`, `--event-id`, `--category`, `--top 10`, `--from-report`
- **Causal cross-log timeline:** `--around "2026-12-09 18:33:15" --window-minutes 3`
- **Before/after comparison:** `--diff previous_report.json`
- **Formats, privacy & gating:** `--format compact-json|markdown|full-json`, `--no-write`, `--redact`, `--fail-on critical|high|medium|low`

---

## Optional Sysinternals Diagnostics (Tier 2)

You can optionally enrich failing services, drivers, and crashing `.exe` events with read-only Microsoft Sysinternals checks (`autorunsc` to spot missing/orphaned binaries and `sigcheck` to verify signatures and versions), plus auto-read `Microsoft-Windows-Sysmon/Operational` if Sysmon is installed.

1. **Automated download (recommended):**
   ```powershell
   python collect_events.py --download-sysinternals
   ```
   Downloads official `Autoruns.zip` and `Sigcheck.zip` over HTTPS from `download.sysinternals.com`, verifies Microsoft Authenticode signatures, and extracts `autorunsc64.exe` / `sigcheck64.exe` into gitignored `tools/sysinternals/`.
2. **Manual / `winget` alternative:**
   Install via `winget install Microsoft.Sysinternals.Autoruns Microsoft.Sysinternals.Sigcheck`, or drop `autorunsc64.exe` and `sigcheck64.exe` into `tools/sysinternals/` (or any folder on `PATH`, or pass `--sysinternals-dir`).
3. **Run an enriched scan:**
   ```powershell
   python collect_events.py --sysinternals
   ```
   > **Note:** Unattended Sysinternals CLI runs pass `-accepteula`, which writes Microsoft's standard EULA-accepted flag under `HKCU\Software\Sysinternals` on first execution. If Sysinternals binaries are absent, `--sysinternals` still completes normally and notes the missing tools in `meta.sysinternals`.

---

## Automated Tests & CI

Pure-Python `unittest` coverage (zero external packages required) validates noise suppression rules, target extraction, priority scoring, time-window filtering, causal timelines, snapshot diffing, PII redaction, and CLI `--fail-on` exit codes on Linux and Windows:

```bash
python -m unittest discover -s tests -v
```
