# AGENTS.md — Windows Event Log Diagnostic CLI

`collect_events.py` is a **strictly read-only**, zero-dependency Windows Event Log triage tool. When invoked with `--stdout`, it prints compact JSON or Markdown directly to `stdout` **without modifying** `eventlog_report.json` or `eventlog_data.js` (unless `--output` is explicitly passed).

Do **not** modify `index.html`, `styles.css`, or `app.js` unless explicitly requested, and do **not** run remediation actions on the host machine unless requested.

---

## Common Agent Recipes

### 1. Top Critical & High Issues (Token-Efficient)
```powershell
python collect_events.py --min-severity high --top 10 --stdout
```
- Or query an existing snapshot offline (instant, no PowerShell call):
```powershell
python collect_events.py --from-report eventlog_report.json --min-severity high --top 10 --stdout
```

### 2. Recent Minutes / Specific Time Window
```powershell
python collect_events.py --last-minutes 15 --stdout --format markdown
python collect_events.py --since "2026-12-10 12:00" --until "2026-12-10 12:20" --stdout
```

### 3. Causal Timeline Around a Crash or Freeze (`--around`)
Returns a **chronological** cross-log event sequence within `±window-minutes` (default `2.0` min):
```powershell
python collect_events.py --around "2026-12-09 18:33:15" --window-minutes 3 --stdout
```
Add `--include-noise` if you also want suppressed DCOM/DNS chatter during that window.

### 4. Before/After Snapshot Diff (`--diff`)
Compare a live scan (or `--from-report current.json`) against an earlier baseline JSON:
```powershell
python collect_events.py --diff baseline_report.json --stdout
```
Outputs `new_issues`, `changed_issues` (`spiking` / `cooling`), `resolved_issues`, and `health_score_delta`.

### 5. Privacy-Safe Output (`--redact`)
Masks computer name, Windows usernames, `C:\Users\<name>` paths, and `S-1-5-21-...` SIDs:
```powershell
python collect_events.py --last-minutes 60 --redact --stdout
```

### 6. Automated Health Gate (`--fail-on`)
```powershell
python collect_events.py --last-minutes 60 --fail-on critical --stdout
```

### 7. Opt-In Sysinternals Enrichment (`--sysinternals`)
If `autorunsc64.exe` / `sigcheck64.exe` are installed in `tools/sysinternals/` (or `PATH`), enriches failing services and crashing binaries with signature, path, version, and missing-binary status (and auto-includes `Microsoft-Windows-Sysmon/Operational` if installed):
```powershell
python collect_events.py --sysinternals --min-severity high --top 10 --stdout
```

---

## Output Modes & Exit Codes

- **Formats (`--format`)**:
  - `compact-json` (default with `--stdout`): Slim ranked issues (`what_to_check`, truncated `sample_message`, `system_context`, no `daily_counts` or raw arrays).
  - `markdown`: Human/LLM-readable digest table/list.
  - `full-json` (default without `--stdout`): Full dashboard schema (`meta`, `stats`, `issues`, `noise_issues`).
- **Exit Codes**:
  - `0`: Success (and `--fail-on` threshold not triggered).
  - `1`: Invalid arguments or runtime/PowerShell error (prints JSON `{"error": "..."}` to `stderr` when `--stdout` JSON mode is active).
  - `2`: `--fail-on` severity threshold triggered by matching actionable/new/spiking events.
