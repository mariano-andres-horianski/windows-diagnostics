#!/usr/bin/env python3
"""Read-only Windows Event Log collector and triage analyzer.

Queries Windows Event Logs via PowerShell Get-WinEvent (no external packages
required), suppresses known benign noise, groups recurring events by target
entity, scores actionable errors/warnings, and writes both JSON and an offline
JS data bundle for index.html.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import agent_tools
import rules
import sysinternals

LEVEL_LABELS = {
    1: "Critical",
    2: "Error",
    3: "Warning",
}

SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

PS_SCRIPT_TEMPLATE = r"""
$ErrorActionPreference = 'Continue'
$logs = @(__LOGS__)
$days = __DAYS__
$maxPerLog = __MAX_PER_LOG__
$outPath = '__OUT_PATH__'
$startUtcStr = '__START_UTC__'
$endUtcStr = '__END_UTC__'

if ([string]::IsNullOrEmpty($startUtcStr)) {
    $startTime = (Get-Date).AddDays(-$days)
} else {
    $startTime = [DateTime]::Parse($startUtcStr, $null, [System.Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
}

$endTime = $null
if (-not [string]::IsNullOrEmpty($endUtcStr)) {
    $endTime = [DateTime]::Parse($endUtcStr, $null, [System.Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
}

$results = @()

foreach ($logName in $logs) {
    $entry = @{
        log_name = $logName
        status = 'ok'
        error_message = $null
        events = @()
    }
    try {
        $gwErr = $null
        $filterTable = @{
            LogName   = $logName
            Level     = 1, 2, 3
            StartTime = $startTime
        }
        if ($null -ne $endTime) {
            $filterTable['EndTime'] = $endTime
        }

        $raw = @(Get-WinEvent -FilterHashtable $filterTable -MaxEvents $maxPerLog -ErrorAction SilentlyContinue -ErrorVariable gwErr)

        if ($raw.Count -eq 0 -and $null -ne $gwErr -and $gwErr.Count -gt 0) {
            $ex = $gwErr[0].Exception
            $msgText = $ex.Message
            if ($ex -is [System.UnauthorizedAccessException] -or $msgText -match 'UnauthorizedAccess|Acceso denegado|Access is denied') {
                $entry.status = 'access_denied'
                $entry.error_message = $msgText
            } elseif ($gwErr[0].FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $msgText -match 'No events were found|No se encontraron eventos') {
                $entry.status = 'empty'
            } elseif ($msgText -match 'could not be found|no se encuentra|does not exist') {
                $entry.status = 'not_found'
                $entry.error_message = $msgText
            } else {
                $entry.status = 'error'
                $entry.error_message = $msgText
            }
        } elseif ($raw.Count -eq 0) {
            $entry.status = 'empty'
        } else {
            $evList = New-Object System.Collections.Generic.List[object]
            foreach ($ev in $raw) {
                $props = @()
                try {
                    if ($null -ne $ev.Properties) {
                        foreach ($p in $ev.Properties) {
                            $v = $p.Value
                            if ($null -eq $v) {
                                $props += ""
                            } elseif ($v -is [byte[]]) {
                                $props += ""
                            } else {
                                $s = "$v"
                                if ($s.Length -gt 500) { $s = $s.Substring(0, 500) }
                                $props += $s
                            }
                        }
                    }
                } catch {
                    $props = @()
                }

                $msg = ""
                try {
                    if ($null -ne $ev.Message) {
                        $msg = [string]$ev.Message
                    }
                } catch {
                    $msg = ""
                }
                if ($msg.Length -gt 3000) {
                    $msg = $msg.Substring(0, 3000)
                }

                $tc = ""
                try {
                    if ($null -ne $ev.TimeCreated) {
                        $tc = $ev.TimeCreated.ToUniversalTime().ToString('o')
                    }
                } catch {
                    $tc = ""
                }

                $evList.Add(@{
                    record_id  = $ev.RecordId
                    event_id   = $ev.Id
                    level      = [int]$ev.Level
                    provider   = [string]$ev.ProviderName
                    time_utc   = $tc
                    process_id = $ev.ProcessId
                    message    = $msg
                    properties = $props
                })
            }
            $entry.events = $evList
        }
    } catch {
        $ex = $_.Exception
        $msgText = $ex.Message
        if ($ex -is [System.UnauthorizedAccessException] -or $msgText -match 'UnauthorizedAccess|Acceso denegado|Access is denied') {
            $entry.status = 'access_denied'
            $entry.error_message = $msgText
        } elseif ($msgText -match 'No events were found|No se encontraron eventos|NoMatchingEventsFound') {
            $entry.status = 'empty'
        } elseif ($msgText -match 'could not be found|no se encuentra|does not exist') {
            $entry.status = 'not_found'
            $entry.error_message = $msgText
        } else {
            $entry.status = 'error'
            $entry.error_message = $msgText
        }
    }
    $results += $entry
}

$json = $results | ConvertTo-Json -Depth 6 -Compress
[System.IO.File]::WriteAllText($outPath, $json, [System.Text.UTF8Encoding]::new($false))
"""


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _parse_iso_utc(value: str) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _first_sentence(message: str, limit: int = 200) -> str:
    if not message:
        return "No event message text provided by Windows."
    cleaned = re.sub(r"\s+", " ", message).strip()
    if not cleaned:
        return "No event message text provided by Windows."
    if len(cleaned) <= limit:
        return cleaned
    cut = cleaned[:limit].rsplit(" ", 1)[0].rstrip(",;:")
    return (cut or cleaned[:limit]) + "..."


def _severity_from_score(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def _compute_health(issue_counts: Dict[str, int]) -> Tuple[int, str]:
    critical = issue_counts.get("critical", 0)
    high = issue_counts.get("high", 0)
    medium = issue_counts.get("medium", 0)
    low = issue_counts.get("low", 0)

    if critical + high + medium + low == 0:
        return 100, "Healthy"

    penalty = (
        min(45, critical * 22)
        + min(32, high * 8)
        + min(18, medium * 3)
        + min(8, low * 1)
    )
    score = max(5, min(100, 100 - penalty))

    if score >= 85:
        status = "Healthy"
    elif score >= 65:
        status = "Attention Needed"
    elif score >= 40:
        status = "Action Recommended"
    else:
        status = "Critical Issues Detected"
    return score, status


def _get_system_context(now_local: datetime) -> Optional[Dict[str, Any]]:
    """Return read-only OS uptime and last boot timestamp using GetTickCount64."""
    try:
        uptime_ms = int(ctypes.windll.kernel32.GetTickCount64())
        uptime_seconds = max(0, uptime_ms // 1000)
        last_boot = now_local - timedelta(seconds=uptime_seconds)
        return {
            "uptime_seconds": uptime_seconds,
            "last_boot_at": last_boot.isoformat(),
        }
    except Exception:
        return None


def query_windows_event_logs(
    logs: List[str],
    days: int,
    max_per_log: int,
    start_time_utc: Optional[datetime] = None,
    end_time_utc: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Invoke PowerShell Get-WinEvent in read-only mode and return parsed log entries."""
    with tempfile.TemporaryDirectory(prefix="eventlog_scan_") as tmpdir:
        tmp_path = Path(tmpdir)
        ps1_path = tmp_path / "query_events.ps1"
        raw_json_path = tmp_path / "raw_events.json"

        start_str = start_time_utc.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if start_time_utc else ""
        end_str = end_time_utc.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if end_time_utc else ""

        logs_literal = ", ".join(_ps_quote(log) for log in logs)
        ps_content = (
            PS_SCRIPT_TEMPLATE.replace("__LOGS__", logs_literal)
            .replace("__DAYS__", str(int(days)))
            .replace("__MAX_PER_LOG__", str(int(max_per_log)))
            .replace("__OUT_PATH__", str(raw_json_path).replace("'", "''"))
            .replace("__START_UTC__", start_str)
            .replace("__END_UTC__", end_str)
        )
        ps1_path.write_text(ps_content, encoding="utf-8")

        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ps1_path),
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode != 0 or not raw_json_path.exists():
            stderr = (proc.stderr or "").strip()
            stdout = (proc.stdout or "").strip()
            raise RuntimeError(
                f"PowerShell Get-WinEvent failed (exit {proc.returncode}): {stderr or stdout}"
            )

        raw_text = raw_json_path.read_text(encoding="utf-8").strip()
        if not raw_text:
            return []
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            return [parsed]
        return parsed


def build_report(
    log_results: List[Dict[str, Any]],
    days: int,
    max_per_log: int,
) -> Dict[str, Any]:
    """Group, filter noise, score, and aggregate raw Windows events into a triage report."""
    now_utc = datetime.now(timezone.utc)
    now_local = now_utc.astimezone()
    cutoff_24h = now_utc - timedelta(hours=24)
    cutoff_7d = now_utc - timedelta(days=7)
    cutoff_14d = now_utc - timedelta(days=14)

    # Build ordered list of local date strings for the window [today-(days-1) .. today]
    today_local = now_local.date()
    date_list = [
        (today_local - timedelta(days=(days - 1 - i))).isoformat()
        for i in range(days)
    ]
    date_index = {d: idx for idx, d in enumerate(date_list)}

    logs_scanned: List[Dict[str, Any]] = []
    groups: Dict[Tuple[str, str, int, int, str], Dict[str, Any]] = {}

    for log_entry in log_results:
        log_name = str(log_entry.get("log_name") or "Unknown")
        status = str(log_entry.get("status") or "ok")
        error_msg = log_entry.get("error_message")
        raw_events = log_entry.get("events") or []
        if isinstance(raw_events, dict):
            raw_events = [raw_events]

        logs_scanned.append(
            {
                "name": log_name,
                "status": status,
                "raw_count": len(raw_events),
                "truncated": len(raw_events) >= max_per_log,
                "error_message": error_msg,
            }
        )

        for ev in raw_events:
            provider = str(ev.get("provider") or "Unknown").strip()
            event_id = int(ev.get("event_id") or 0)
            level = int(ev.get("level") or 3)
            if level not in (1, 2, 3):
                level = 3

            dt_utc = _parse_iso_utc(str(ev.get("time_utc") or ""))
            if dt_utc is None:
                continue
            dt_local = dt_utc.astimezone()
            local_date = dt_local.date().isoformat()

            props = ev.get("properties") or []
            if isinstance(props, str):
                props = [props]
            message = str(ev.get("message") or "").strip()

            target = rules.extract_target(provider, event_id, props, message)
            target_norm = (target or "").lower()
            key = (log_name, provider, event_id, level, target_norm)

            grp = groups.get(key)
            if grp is None:
                slug = hashlib.sha1(
                    f"{log_name}|{provider}|{event_id}|{level}|{target_norm}".encode("utf-8")
                ).hexdigest()[:12]
                grp = {
                    "id": slug,
                    "log_name": log_name,
                    "provider": provider,
                    "event_id": event_id,
                    "windows_level": level,
                    "windows_level_label": LEVEL_LABELS.get(level, "Warning"),
                    "target": target,
                    "events": [],
                    "daily_counts": [0] * days,
                    "dates_seen": set(),
                }
                groups[key] = grp

            grp["events"].append(
                {
                    "dt_utc": dt_utc,
                    "timestamp": dt_local.isoformat(),
                    "local_date": local_date,
                    "record_id": ev.get("record_id"),
                    "process_id": ev.get("process_id"),
                    "message": message[:2500],
                }
            )
            if local_date in date_index:
                grp["daily_counts"][date_index[local_date]] += 1
            grp["dates_seen"].add(local_date)

    timeline_buckets: Dict[str, Dict[str, int]] = {
        d: {"critical": 0, "error": 0, "warning": 0, "noise": 0} for d in date_list
    }

    actionable_issues: List[Dict[str, Any]] = []
    noise_issues: List[Dict[str, Any]] = []

    total_raw_events = 0
    actionable_raw_events = 0
    suppressed_noise_events = 0

    for grp in groups.values():
        events_sorted = sorted(grp["events"], key=lambda x: x["dt_utc"], reverse=True)
        count = len(events_sorted)
        total_raw_events += count

        count_24h = sum(1 for e in events_sorted if e["dt_utc"] >= cutoff_24h)
        count_7d = sum(1 for e in events_sorted if e["dt_utc"] >= cutoff_7d)
        distinct_days = len(grp["dates_seen"])
        last_dt = events_sorted[0]["dt_utc"]
        first_dt = events_sorted[-1]["dt_utc"]
        sample_message = next((e["message"] for e in events_sorted if e["message"]), "")

        provider = grp["provider"]
        event_id = grp["event_id"]
        level = grp["windows_level"]
        target = grp["target"]

        is_noise, noise_reason = rules.evaluate_noise(
            provider, event_id, level, count, count_24h
        )

        rule = rules.get_issue_rule(provider, event_id)
        category = (
            rule["category"]
            if rule and rule.get("category")
            else rules.infer_category(provider, grp["log_name"], sample_message)
        )
        title = rules.format_issue_title(rule, provider, event_id, target)
        what_to_check = list(rule.get("what_to_check", [])) if rule else []
        summary = (
            rule["summary"]
            if rule and rule.get("summary")
            else _first_sentence(sample_message)
        )

        priority_reasons: List[str] = []
        base_score = {1: 55, 2: 35, 3: 18}.get(level, 18)
        priority_reasons.append(f"Base {LEVEL_LABELS.get(level, 'Warning')} (+{base_score})")
        score = base_score

        if rule and rule.get("impact_boost"):
            boost = int(rule["impact_boost"])
            score += boost
            sign = "+" if boost >= 0 else ""
            priority_reasons.append(f"Known impact rule ({sign}{boost})")

        if count_24h > 0:
            score += 12
            priority_reasons.append("Active in last 24h (+12)")
        elif count_7d > 0:
            score += 6
            priority_reasons.append("Seen in last 7d (+6)")
        elif last_dt < cutoff_14d:
            score -= 5
            priority_reasons.append("Older than 14d (-5)")

        if count >= 20:
            score += 12
            priority_reasons.append(f"High volume: {count}x (+12)")
        elif count >= 5:
            score += 8
            priority_reasons.append(f"Recurring: {count}x (+8)")
        elif count >= 2:
            score += 4
            priority_reasons.append(f"Repeated: {count}x (+4)")

        if distinct_days >= 5:
            score += 6
            priority_reasons.append(f"Spans {distinct_days} days (+6)")

        # Shutdown-time VSS 8193 nuance: don't alarm user over benign shutdown race
        if (
            provider.lower() == "vss"
            and event_id == 8193
            and "0x8007045b" in sample_message.lower()
        ):
            score -= 12
            priority_reasons.append("Occurred during shutdown 0x8007045b (-12)")
            note = "0x8007045b detected: Windows was shutting down when VSS ran, which is normally harmless."
            if note not in what_to_check:
                what_to_check.insert(0, note)

        if is_noise:
            score = min(15, max(0, score))
            severity = "low"
            suppressed_noise_events += count
            for idx, day_count in enumerate(grp["daily_counts"]):
                if day_count:
                    timeline_buckets[date_list[idx]]["noise"] += day_count
        else:
            score = max(0, min(100, score))
            severity = _severity_from_score(score)
            actionable_raw_events += count
            bucket_key = {1: "critical", 2: "error", 3: "warning"}.get(level, "warning")
            for idx, day_count in enumerate(grp["daily_counts"]):
                if day_count:
                    timeline_buckets[date_list[idx]][bucket_key] += day_count

        recent_occurrences = [
            {
                "timestamp": e["timestamp"],
                "record_id": e["record_id"],
                "process_id": e["process_id"],
                "message": e["message"],
            }
            for e in events_sorted[:15]
        ]

        issue_obj = {
            "id": grp["id"],
            "title": title,
            "category": category,
            "severity": severity,
            "priority_score": score,
            "priority_reasons": priority_reasons,
            "windows_level": level,
            "windows_level_label": grp["windows_level_label"],
            "log_name": grp["log_name"],
            "provider": provider,
            "event_id": event_id,
            "target": target,
            "count": count,
            "count_24h": count_24h,
            "count_7d": count_7d,
            "distinct_days": distinct_days,
            "first_seen": first_dt.astimezone().isoformat(),
            "last_seen": last_dt.astimezone().isoformat(),
            "_last_seen_epoch": last_dt.timestamp(),
            "daily_counts": grp["daily_counts"],
            "summary": summary,
            "what_to_check": what_to_check,
            "is_noise": is_noise,
            "noise_reason": noise_reason,
            "sample_message": sample_message,
            "recent_occurrences": recent_occurrences,
            "occurrence_timestamps": [int(e["dt_utc"].timestamp()) for e in events_sorted],
        }

        if is_noise:
            noise_issues.append(issue_obj)
        else:
            actionable_issues.append(issue_obj)

    actionable_issues.sort(
        key=lambda x: (-x["priority_score"], -x["_last_seen_epoch"])
    )
    noise_issues.sort(
        key=lambda x: (-x["count"], -x["_last_seen_epoch"])
    )

    for item in actionable_issues:
        item.pop("_last_seen_epoch", None)
    for item in noise_issues:
        item.pop("_last_seen_epoch", None)

    issue_counts = {
        "critical": sum(1 for i in actionable_issues if i["severity"] == "critical"),
        "high": sum(1 for i in actionable_issues if i["severity"] == "high"),
        "medium": sum(1 for i in actionable_issues if i["severity"] == "medium"),
        "low": sum(1 for i in actionable_issues if i["severity"] == "low"),
        "total_actionable": len(actionable_issues),
        "total_noise_groups": len(noise_issues),
    }

    health_score, health_status = _compute_health(issue_counts)
    noise_pct = (
        round((suppressed_noise_events / total_raw_events) * 100.0, 1)
        if total_raw_events > 0
        else 0.0
    )

    daily_timeline = [
        {
            "date": d,
            "critical": timeline_buckets[d]["critical"],
            "error": timeline_buckets[d]["error"],
            "warning": timeline_buckets[d]["warning"],
            "noise": timeline_buckets[d]["noise"],
        }
        for d in date_list
    ]

    cat_map: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"category": "", "issue_count": 0, "raw_events": 0, "max_severity": "low", "max_rank": 0}
    )
    for item in actionable_issues:
        cat = item["category"]
        entry = cat_map[cat]
        entry["category"] = cat
        entry["issue_count"] += 1
        entry["raw_events"] += item["count"]
        rank = SEVERITY_RANK.get(item["severity"], 1)
        if rank > entry["max_rank"]:
            entry["max_rank"] = rank
            entry["max_severity"] = item["severity"]

    category_breakdown = sorted(
        (
            {
                "category": v["category"],
                "issue_count": v["issue_count"],
                "raw_events": v["raw_events"],
                "max_severity": v["max_severity"],
            }
            for v in cat_map.values()
        ),
        key=lambda x: (-SEVERITY_RANK[x["max_severity"]], -x["issue_count"], x["category"]),
    )

    sys_ctx = _get_system_context(now_local)
    meta_block: Dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": now_local.isoformat(),
        "computer_name": os.environ.get("COMPUTERNAME") or platform.node(),
        "os_version": f"{platform.system()} {platform.release()} ({platform.version()})",
        "window_days": days,
        "max_per_log": max_per_log,
        "logs_scanned": logs_scanned,
    }
    if sys_ctx is not None:
        meta_block["system_context"] = sys_ctx

    return {
        "meta": meta_block,
        "stats": {
            "health_score": health_score,
            "health_status": health_status,
            "total_raw_events": total_raw_events,
            "actionable_raw_events": actionable_raw_events,
            "suppressed_noise_events": suppressed_noise_events,
            "noise_reduction_pct": noise_pct,
            "issue_counts": issue_counts,
            "daily_timeline": daily_timeline,
            "category_breakdown": category_breakdown,
        },
        "issues": actionable_issues,
        "noise_issues": noise_issues,
    }


def write_outputs(
    report: Dict[str, Any],
    output_path: Path,
    write_js_bundle: bool,
) -> Tuple[Path, Optional[Path]]:
    """Write the JSON report and optional offline JS data bundle."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    json_text = json.dumps(report, indent=2, ensure_ascii=False)
    output_path.write_text(json_text, encoding="utf-8")

    js_path: Optional[Path] = None
    if write_js_bundle:
        if output_path.name == "eventlog_report.json":
            js_path = output_path.parent / "eventlog_data.js"
        else:
            js_path = output_path.parent / f"{output_path.stem}_data.js"

        compact_json = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
        safe_json = compact_json.replace("</", "<\\/")
        js_path.write_text(
            f"window.__EVENTLOG_DATA__ = {safe_json};\n",
            encoding="utf-8",
        )

    return output_path, js_path


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    default_out = Path(__file__).resolve().parent / "eventlog_report.json"
    parser = argparse.ArgumentParser(
        description="Read Windows Event Logs (read-only) and generate a prioritized JSON triage report."
    )
    parser.add_argument(
        "--days",
        type=int,
        default=30,
        help="Number of days back to inspect (default: 30).",
    )
    parser.add_argument(
        "--logs",
        nargs="+",
        default=["System", "Application", "Setup"],
        help="Event logs to scan (default: System Application Setup).",
    )
    parser.add_argument(
        "--include-security",
        action="store_true",
        help="Also attempt to read the Security log (requires administrator privileges).",
    )
    parser.add_argument(
        "--max-per-log",
        type=int,
        default=5000,
        help="Safety cap of most recent events to read per log (default: 5000).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"Output file path (default when writing: {default_out}).",
    )
    parser.add_argument(
        "--no-js-bundle",
        action="store_true",
        help="Skip writing companion eventlog_data.js for zero-server file:// loading.",
    )

    # Agent / query options
    parser.add_argument(
        "--last-minutes",
        type=float,
        default=None,
        help="Inspect only the last N minutes instead of --days.",
    )
    parser.add_argument(
        "--since",
        type=str,
        default=None,
        help="Filter start timestamp (e.g. '2026-12-09 18:00' or '2026-12-09').",
    )
    parser.add_argument(
        "--until",
        type=str,
        default=None,
        help="Filter end timestamp (e.g. '2026-12-09 18:30' or '2026-12-09').",
    )
    parser.add_argument(
        "--around",
        type=str,
        default=None,
        help="Return chronological cross-log events around this timestamp.",
    )
    parser.add_argument(
        "--window-minutes",
        type=float,
        default=2.0,
        help="Half-window in minutes for --around queries (default: 2.0).",
    )
    parser.add_argument(
        "--from-report",
        type=Path,
        default=None,
        help="Query an existing eventlog_report.json file instead of scanning live logs.",
    )
    parser.add_argument(
        "--diff",
        type=Path,
        default=None,
        help="Compare current scan (or --from-report) against a baseline report JSON.",
    )
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high", "critical"],
        default=None,
        help="Keep only issues at or above this severity.",
    )
    parser.add_argument(
        "--provider",
        type=str,
        default=None,
        help="Case-insensitive substring filter on provider name.",
    )
    parser.add_argument(
        "--event-id",
        nargs="+",
        type=int,
        default=None,
        help="Filter by one or more Windows Event IDs.",
    )
    parser.add_argument(
        "--category",
        type=str,
        default=None,
        help="Case-insensitive substring filter on triage category.",
    )
    parser.add_argument(
        "--include-noise",
        action="store_true",
        help="Include suppressed noise events/groups in query or --around output.",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=None,
        help="Limit output to top N issues or events.",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print structured output to stdout (skips overwriting dashboard files unless --output is set).",
    )
    parser.add_argument(
        "--format",
        choices=["full-json", "compact-json", "markdown"],
        default=None,
        help="Output format (default: compact-json with --stdout, full-json otherwise).",
    )
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Do not write any files to disk.",
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="Mask computer name, Windows usernames, user paths, and SIDs in output.",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 2 if matching actionable issues at/above this severity are found.",
    )
    parser.add_argument(
        "--sysinternals",
        action="store_true",
        help="Enrich actionable issues with read-only Sysinternals checks (autorunsc, sigcheck) and detect Sysmon log.",
    )
    parser.add_argument(
        "--sysinternals-dir",
        type=Path,
        default=None,
        help="Custom folder containing autorunsc64.exe / sigcheck64.exe (default: tools/sysinternals).",
    )
    parser.add_argument(
        "--download-sysinternals",
        action="store_true",
        help="Download official Autoruns & Sigcheck from download.sysinternals.com, verify Microsoft signatures, and extract to tools/sysinternals/.",
    )
    return parser.parse_args(argv)


def _configure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _emit_error(msg: str, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"error": msg}, ensure_ascii=False), file=sys.stderr)
    else:
        print(f"Error: {msg}", file=sys.stderr)
    return 1


def _load_json_report(path: Path) -> Dict[str, Any]:
    resolved = path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Report file not found: {resolved}")
    data = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "issues" not in data or "meta" not in data:
        raise ValueError(f"Invalid report JSON structure in: {resolved}")
    return data


def _check_fail_on(payload: Dict[str, Any], fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_RANK[fail_on]
    mode = payload.get("mode")

    if mode == "around":
        max_level = 1 if fail_on == "critical" else (2 if fail_on == "high" else 3)
        return any(
            not ev.get("is_noise") and int(ev.get("level") or 3) <= max_level
            for ev in (payload.get("events") or [])
        )

    if mode == "diff":
        candidates = list(payload.get("new_issues") or [])
        candidates.extend(
            c for c in (payload.get("changed_issues") or []) if c.get("trend") == "spiking"
        )
        return any(
            SEVERITY_RANK.get(str(i.get("severity") or "").lower(), 0) >= threshold
            for i in candidates
        )

    return any(
        not i.get("is_noise")
        and SEVERITY_RANK.get(str(i.get("severity") or "").lower(), 0) >= threshold
        for i in (payload.get("issues") or [])
    )


def main(argv: Optional[List[str]] = None) -> int:
    _configure_utf8_streams()
    args = parse_args(argv)
    default_out = Path(__file__).resolve().parent / "eventlog_report.json"

    out_format = args.format or ("compact-json" if args.stdout else "full-json")
    as_json_err = args.stdout and out_format != "markdown"

    if args.days < 1 or args.max_per_log < 1:
        return _emit_error("--days and --max-per-log must be >= 1.", as_json_err)
    if args.window_minutes <= 0:
        return _emit_error("--window-minutes must be > 0.", as_json_err)
    if args.last_minutes is not None and args.last_minutes <= 0:
        return _emit_error("--last-minutes must be > 0.", as_json_err)
    if args.top is not None and args.top < 0:
        return _emit_error("--top must be >= 0.", as_json_err)
    if args.around and (args.last_minutes is not None or args.since or args.until):
        return _emit_error(
            "--around cannot be combined with --last-minutes, --since, or --until.",
            as_json_err,
        )
    if args.last_minutes is not None and args.since:
        return _emit_error("--last-minutes cannot be combined with --since.", as_json_err)
    if args.around and args.diff:
        return _emit_error("--around cannot be combined with --diff.", as_json_err)

    if args.download_sysinternals:
        if platform.system().lower() != "windows":
            return _emit_error("--download-sysinternals requires Windows for Authenticode verification.", as_json_err)
        if not args.stdout:
            print("Downloading official Sysinternals tools (Autoruns, Sigcheck) from download.sysinternals.com...")
        dl_res = sysinternals.download_sysinternals(dest_dir=args.sysinternals_dir)
        if not args.sysinternals:
            if args.stdout:
                print(json.dumps(dl_res, indent=2, ensure_ascii=False))
            else:
                print(f"Destination : {dl_res['destination']}")
                for fpath in dl_res["downloaded_files"]:
                    print(f"  - Extracted: {fpath}")
                for exe_name, subj in dl_res["verified_executables"].items():
                    print(f"  - Verified : {exe_name} ({subj})")
                for err in dl_res["errors"]:
                    print(f"  - Error    : {err}", file=sys.stderr)
            return 0 if dl_res["success"] else 1
        if not dl_res["success"]:
            return _emit_error("; ".join(dl_res["errors"]) or "Sysinternals download failed.", as_json_err)

    now_utc = datetime.now(timezone.utc)
    start_utc: Optional[datetime] = None
    end_utc: Optional[datetime] = None
    around_target_utc: Optional[datetime] = None

    try:
        if args.around:
            around_target_utc = agent_tools.parse_cli_datetime(args.around, is_end=False)
            delta = timedelta(minutes=float(args.window_minutes))
            start_utc = around_target_utc - delta
            end_utc = around_target_utc + delta
        elif args.last_minutes is not None:
            end_utc = agent_tools.parse_cli_datetime(args.until, is_end=True) if args.until else now_utc
            start_utc = end_utc - timedelta(minutes=float(args.last_minutes))
        else:
            if args.since:
                start_utc = agent_tools.parse_cli_datetime(args.since, is_end=False)
            if args.until:
                end_utc = agent_tools.parse_cli_datetime(args.until, is_end=True)

        if start_utc and end_utc and start_utc > end_utc:
            return _emit_error("Start timestamp must be earlier than end timestamp.", as_json_err)
    except ValueError as exc:
        return _emit_error(str(exc), as_json_err)

    logs = list(dict.fromkeys(args.logs))
    if args.include_security and "Security" not in logs:
        logs.append("Security")

    sysmon_status: Optional[Dict[str, Any]] = None
    if args.sysinternals and args.from_report is None:
        sysmon_status = sysinternals.detect_sysmon_log()
        if sysmon_status.get("detected") and sysmon_status.get("enabled"):
            sysmon_log_name = "Microsoft-Windows-Sysmon/Operational"
            if sysmon_log_name not in logs:
                logs.append(sysmon_log_name)

    if args.from_report is None and platform.system().lower() != "windows":
        return _emit_error("Live scanning requires Windows (or pass --from-report).", as_json_err)

    # Collect raw events or load existing snapshot
    raw_log_results: Optional[List[Dict[str, Any]]] = None
    report: Optional[Dict[str, Any]] = None

    try:
        if args.from_report is not None:
            report = _load_json_report(args.from_report)
        else:
            if not args.stdout:
                print(f"Scanning Windows Event Logs ({', '.join(logs)})...")
            raw_log_results = query_windows_event_logs(
                logs,
                args.days,
                args.max_per_log,
                start_time_utc=start_utc,
                end_time_utc=end_utc,
            )
    except Exception as exc:
        return _emit_error(f"Failed to read event logs: {exc}", as_json_err)

    # Build payload according to active mode
    try:
        if around_target_utc is not None:
            if report is not None:
                payload = agent_tools.build_causal_timeline_from_report(
                    report,
                    target_utc=around_target_utc,
                    window_minutes=args.window_minutes,
                    include_noise=args.include_noise,
                    provider_filter=args.provider,
                    event_ids=args.event_id,
                    top=args.top,
                )
            else:
                payload = agent_tools.build_causal_timeline(
                    raw_log_results or [],
                    target_utc=around_target_utc,
                    window_minutes=args.window_minutes,
                    include_noise=args.include_noise,
                    provider_filter=args.provider,
                    event_ids=args.event_id,
                    top=args.top,
                )
        elif args.diff is not None:
            baseline_report = _load_json_report(args.diff)
            if report is None:
                report = build_report(raw_log_results or [], args.days, args.max_per_log)
            if args.sysinternals:
                sysinternals.enrich_report_with_sysinternals(
                    report, custom_dir=args.sysinternals_dir, sysmon_status=sysmon_status
                )
            payload = agent_tools.build_report_diff(
                baseline_report,
                report,
                min_severity=args.min_severity,
                top=args.top,
            )
        else:
            if report is None:
                report = build_report(raw_log_results or [], args.days, args.max_per_log)
            if args.sysinternals:
                sysinternals.enrich_report_with_sysinternals(
                    report, custom_dir=args.sysinternals_dir, sysmon_status=sysmon_status
                )

            has_query_filters = any(
                [
                    start_utc is not None,
                    end_utc is not None,
                    args.min_severity is not None,
                    args.provider is not None,
                    args.event_id is not None,
                    args.category is not None,
                    args.top is not None,
                    args.include_noise,
                ]
            )

            if out_format in ("compact-json", "markdown") or has_query_filters:
                filtered_issues, filtered_noise = agent_tools.filter_report_issues(
                    report,
                    start_utc=start_utc,
                    end_utc=end_utc,
                    min_severity=args.min_severity,
                    provider=args.provider,
                    event_ids=args.event_id,
                    category=args.category,
                    include_noise=args.include_noise,
                    top=args.top,
                )
                if out_format in ("compact-json", "markdown"):
                    filters_applied = {
                        "since": start_utc.astimezone().isoformat() if start_utc else None,
                        "until": end_utc.astimezone().isoformat() if end_utc else None,
                        "min_severity": args.min_severity,
                        "provider": args.provider,
                        "event_ids": args.event_id,
                        "category": args.category,
                        "include_noise": args.include_noise,
                        "top": args.top,
                    }
                    payload = agent_tools.build_compact_report(
                        report,
                        filtered_issues,
                        filtered_noise,
                        filters_applied=filters_applied,
                        include_noise=args.include_noise,
                    )
                else:
                    payload = dict(report)
                    payload["issues"] = filtered_issues
                    if args.include_noise:
                        payload["noise_issues"] = filtered_noise
            else:
                payload = report
    except Exception as exc:
        return _emit_error(f"Analysis failed: {exc}", as_json_err)

    if args.redact:
        comp_name = (
            (payload.get("meta") or {}).get("computer_name")
            or os.environ.get("COMPUTERNAME")
            or platform.node()
        )
        payload = agent_tools.redact_payload(
            payload,
            computer_name=comp_name,
            username=os.environ.get("USERNAME"),
        )

    should_write = (not args.no_write) and (not args.stdout or args.output is not None)
    json_path: Optional[Path] = None
    js_path: Optional[Path] = None

    if should_write:
        target_out = (args.output or default_out).resolve()
        is_full_dashboard_report = (
            around_target_utc is None
            and args.diff is None
            and out_format == "full-json"
            and "stats" in payload
            and "noise_issues" in payload
        )
        if is_full_dashboard_report:
            json_path, js_path = write_outputs(
                payload, target_out, write_js_bundle=not args.no_js_bundle
            )
        else:
            target_out.parent.mkdir(parents=True, exist_ok=True)
            if out_format == "markdown":
                target_out.write_text(agent_tools.format_markdown(payload), encoding="utf-8")
            else:
                target_out.write_text(
                    json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
                )
            json_path = target_out

    if args.stdout:
        if out_format == "markdown":
            print(agent_tools.format_markdown(payload))
        else:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if around_target_utc is not None or args.diff is not None or out_format != "full-json":
            print(agent_tools.format_markdown(payload))
        else:
            stats = payload["stats"]
            counts = stats["issue_counts"]
            print("\n=== Scan Summary ===")
            print(f"Health Score   : {stats['health_score']}/100 ({stats['health_status']})")
            print(f"Raw Events     : {stats['total_raw_events']} read")
            print(
                f"Noise Filtered : {stats['suppressed_noise_events']} events "
                f"({stats['noise_reduction_pct']}% reduction across {counts['total_noise_groups']} group(s))"
            )
            print(
                f"Actionable     : {counts['total_actionable']} issue group(s) "
                f"[Critical: {counts['critical']}, High: {counts['high']}, "
                f"Medium: {counts['medium']}, Low: {counts['low']}]"
            )
            for log_info in payload["meta"]["logs_scanned"]:
                extra = f" ({log_info['error_message']})" if log_info["status"] == "access_denied" else ""
                print(
                    f"  - {log_info['name']}: {log_info['status']} ({log_info['raw_count']} events){extra}"
                )
            sysint_meta = (payload.get("meta") or {}).get("sysinternals")
            if isinstance(sysint_meta, dict):
                ar = sysint_meta.get("autorunsc") or {}
                sc = sysint_meta.get("sigcheck") or {}
                print(
                    f"Sysinternals   : autorunsc={'ok' if ar.get('found') else 'missing'} "
                    f"| sigcheck={'ok' if sc.get('found') else 'missing'} "
                    f"| enriched={sysint_meta.get('enriched_issue_count', 0)} issue(s)"
                )
                if sysint_meta.get("hint"):
                    print(f"  - Hint: {sysint_meta['hint']}")

        if json_path:
            print(f"\nJSON report    : {json_path}")
        if js_path:
            print(f"Offline bundle : {js_path}")
            print("Open index.html in any browser to view the offline dashboard.")

    if _check_fail_on(payload, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
