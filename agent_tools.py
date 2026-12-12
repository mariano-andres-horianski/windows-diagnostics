"""Agent-focused filtering, causal timeline, diffing, formatting, and redaction helpers.

Pure-Python standard-library module used by collect_events.py to serve compact,
token-efficient, strictly read-only Windows Event Log diagnostics to CLI agents.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import rules

SEVERITY_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

LEVEL_LABELS: Dict[int, str] = {
    1: "Critical",
    2: "Error",
    3: "Warning",
}


def parse_cli_datetime(value: str, is_end: bool = False) -> datetime:
    """Parse an ISO-8601, space-separated, or YYYY-MM-DD timestamp into UTC datetime.

    Naive datetimes are interpreted in the local system timezone.
    For is_end=True:
      - date-only ('YYYY-MM-DD') expands to 23:59:59.999999 local time
      - minute-precision ('YYYY-MM-DDTHH:MM' or 'YYYY-MM-DD HH:MM') expands to :59.999999
    """
    text = (value or "").strip()
    if not text:
        raise ValueError("Empty timestamp string.")

    local_tz = datetime.now().astimezone().tzinfo

    # Date-only: YYYY-MM-DD
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        dt = datetime.fromisoformat(text)
        if is_end:
            dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
        dt = dt.replace(tzinfo=local_tz)
        return dt.astimezone(timezone.utc)

    # Check if seconds are omitted (e.g. YYYY-MM-DDTHH:MM or YYYY-MM-DD HH:MM[+/-offset])
    has_seconds = bool(re.search(r"\d{2}:\d{2}:\d{2}", text))

    normalized = text
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    # Allow space separator between date and time
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}", normalized):
        normalized = normalized[:10] + "T" + normalized[11:]

    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(
            f"Invalid timestamp '{value}'. Expected ISO-8601 or 'YYYY-MM-DD[ HH:MM[:SS]]'."
        ) from exc

    if is_end and not has_seconds:
        dt = dt.replace(second=59, microsecond=999999)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=local_tz)

    return dt.astimezone(timezone.utc)


def _parse_iso_utc(value: str) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.now().astimezone().tzinfo)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _match_issue_time_window(
    item: Dict[str, Any],
    start_utc: Optional[datetime],
    end_utc: Optional[datetime],
) -> Tuple[bool, int, Optional[str]]:
    """Return (matched, count_in_range, last_seen_in_range_iso) for an issue."""
    if start_utc is None and end_utc is None:
        return True, int(item.get("count") or 0), item.get("last_seen")

    start_sec = int(start_utc.timestamp()) if start_utc is not None else -10**15
    end_sec = int(end_utc.timestamp()) if end_utc is not None else 10**15

    occ_ts = item.get("occurrence_timestamps")
    if isinstance(occ_ts, list):
        matches = [int(t) for t in occ_ts if start_sec <= int(t) <= end_sec]
        if not matches:
            return False, 0, None
        latest_iso = datetime.fromtimestamp(max(matches), tz=timezone.utc).astimezone().isoformat()
        return True, len(matches), latest_iso

    # Fallback for older reports without occurrence_timestamps
    recent = item.get("recent_occurrences") or []
    matched_recent: List[datetime] = []
    for occ in recent:
        dt = _parse_iso_utc(str(occ.get("timestamp") or ""))
        if dt is not None:
            sec = int(dt.timestamp())
            if start_sec <= sec <= end_sec:
                matched_recent.append(dt)
    if matched_recent:
        latest_iso = max(matched_recent).astimezone().isoformat()
        return True, len(matched_recent), latest_iso

    if int(item.get("count") or 0) > len(recent):
        first_dt = _parse_iso_utc(str(item.get("first_seen") or ""))
        last_dt = _parse_iso_utc(str(item.get("last_seen") or ""))
        if first_dt and last_dt:
            if int(last_dt.timestamp()) >= start_sec and int(first_dt.timestamp()) <= end_sec:
                return True, int(item.get("count") or 0), item.get("last_seen")

    return False, 0, None


def _filter_issue_list(
    items: Sequence[Dict[str, Any]],
    start_utc: Optional[datetime] = None,
    end_utc: Optional[datetime] = None,
    min_severity: Optional[str] = None,
    provider: Optional[str] = None,
    event_ids: Optional[Set[int]] = None,
    category: Optional[str] = None,
    apply_severity: bool = True,
) -> List[Dict[str, Any]]:
    min_rank = SEVERITY_RANK.get((min_severity or "").lower(), 0) if apply_severity else 0
    prov_q = (provider or "").strip().lower()
    cat_q = (category or "").strip().lower()
    windowed = start_utc is not None or end_utc is not None

    matched_items: List[Dict[str, Any]] = []
    for item in items:
        if min_rank and SEVERITY_RANK.get(str(item.get("severity") or "").lower(), 0) < min_rank:
            continue
        if prov_q and prov_q not in str(item.get("provider") or "").lower():
            continue
        if event_ids and int(item.get("event_id") or 0) not in event_ids:
            continue
        if cat_q and cat_q not in str(item.get("category") or "").lower():
            continue

        ok, in_range_count, last_in_range = _match_issue_time_window(item, start_utc, end_utc)
        if not ok:
            continue

        cloned = copy.deepcopy(item)
        if windowed:
            cloned["count_in_range"] = in_range_count
            if last_in_range:
                cloned["last_seen_in_range"] = last_in_range
        matched_items.append(cloned)

    return matched_items


def filter_report_issues(
    report: Dict[str, Any],
    start_utc: Optional[datetime] = None,
    end_utc: Optional[datetime] = None,
    min_severity: Optional[str] = None,
    provider: Optional[str] = None,
    event_ids: Optional[Iterable[int]] = None,
    category: Optional[str] = None,
    include_noise: bool = False,
    top: Optional[int] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Filter actionable issues (and optionally noise_issues) from a report."""
    ev_set: Optional[Set[int]] = set(int(x) for x in event_ids) if event_ids else None

    issues = _filter_issue_list(
        report.get("issues") or [],
        start_utc=start_utc,
        end_utc=end_utc,
        min_severity=min_severity,
        provider=provider,
        event_ids=ev_set,
        category=category,
        apply_severity=True,
    )
    if top is not None and top >= 0:
        issues = issues[:top]

    noise: List[Dict[str, Any]] = []
    if include_noise:
        noise = _filter_issue_list(
            report.get("noise_issues") or [],
            start_utc=start_utc,
            end_utc=end_utc,
            min_severity=None,
            provider=provider,
            event_ids=ev_set,
            category=category,
            apply_severity=False,
        )
        if top is not None and top >= 0:
            noise = noise[:top]

    return issues, noise


def _slim_issue(item: Dict[str, Any], msg_limit: int = 500) -> Dict[str, Any]:
    sample = str(item.get("sample_message") or "")
    if len(sample) > msg_limit:
        sample = sample[: msg_limit - 3] + "..."

    slim: Dict[str, Any] = {
        "id": item.get("id"),
        "severity": item.get("severity"),
        "priority_score": item.get("priority_score"),
        "title": item.get("title"),
        "category": item.get("category"),
        "log_name": item.get("log_name"),
        "provider": item.get("provider"),
        "event_id": item.get("event_id"),
        "target": item.get("target"),
        "count": item.get("count"),
    }
    if "count_in_range" in item:
        slim["count_in_range"] = item["count_in_range"]
    if "last_seen_in_range" in item:
        slim["last_seen_in_range"] = item["last_seen_in_range"]
    slim.update(
        {
            "count_24h": item.get("count_24h"),
            "first_seen": item.get("first_seen"),
            "last_seen": item.get("last_seen"),
            "summary": item.get("summary"),
            "what_to_check": item.get("what_to_check") or [],
            "sample_message": sample,
        }
    )
    if item.get("is_noise"):
        slim["is_noise"] = True
        slim["noise_reason"] = item.get("noise_reason")
    if item.get("sysinternals"):
        slim["sysinternals"] = item["sysinternals"]
    return slim


def build_compact_report(
    report: Dict[str, Any],
    filtered_issues: List[Dict[str, Any]],
    filtered_noise: List[Dict[str, Any]],
    filters_applied: Dict[str, Any],
    include_noise: bool = False,
) -> Dict[str, Any]:
    """Produce a token-efficient JSON payload for AI agent consumption."""
    meta = report.get("meta") or {}
    stats = report.get("stats") or {}

    slim_issues = [_slim_issue(i) for i in filtered_issues]
    slim_noise = [_slim_issue(n) for n in filtered_noise]

    matched_counts = {
        "critical": sum(1 for i in slim_issues if i.get("severity") == "critical"),
        "high": sum(1 for i in slim_issues if i.get("severity") == "high"),
        "medium": sum(1 for i in slim_issues if i.get("severity") == "medium"),
        "low": sum(1 for i in slim_issues if i.get("severity") == "low"),
        "matched_actionable": len(slim_issues),
    }

    payload: Dict[str, Any] = {
        "mode": "query",
        "meta": {
            "computer_name": meta.get("computer_name"),
            "os_version": meta.get("os_version"),
            "generated_at": meta.get("generated_at"),
            "system_context": meta.get("system_context"),
            "sysinternals": meta.get("sysinternals"),
            "logs_scanned": meta.get("logs_scanned") or [],
            "filters_applied": filters_applied,
        },
        "stats": {
            "health_score": stats.get("health_score"),
            "health_status": stats.get("health_status"),
            "total_raw_events": stats.get("total_raw_events"),
            "suppressed_noise_events": stats.get("suppressed_noise_events"),
            "noise_reduction_pct": stats.get("noise_reduction_pct"),
            "matched_issue_count": len(slim_issues),
            "issue_counts": matched_counts,
        },
        "issues": slim_issues,
    }
    if include_noise:
        payload["noise_issues"] = slim_noise
    return payload


def build_causal_timeline(
    log_results: List[Dict[str, Any]],
    target_utc: datetime,
    window_minutes: float = 2.0,
    include_noise: bool = False,
    provider_filter: Optional[str] = None,
    event_ids: Optional[Iterable[int]] = None,
    top: Optional[int] = None,
) -> Dict[str, Any]:
    """Build a chronological cross-log event timeline around target_utc."""
    delta = timedelta(minutes=float(window_minutes))
    start_utc = target_utc - delta
    end_utc = target_utc + delta
    prov_q = (provider_filter or "").strip().lower()
    ev_set: Optional[Set[int]] = set(int(x) for x in event_ids) if event_ids else None

    # First pass: collect events in window & track group counts for conditional noise rules
    raw_in_window: List[Dict[str, Any]] = []
    group_counts: Dict[Tuple[str, int, int], int] = {}

    for log_entry in log_results:
        log_name = str(log_entry.get("log_name") or "Unknown")
        events = log_entry.get("events") or []
        if isinstance(events, dict):
            events = [events]

        for ev in events:
            dt_utc = _parse_iso_utc(str(ev.get("time_utc") or ""))
            if dt_utc is None or dt_utc < start_utc or dt_utc > end_utc:
                continue
            provider = str(ev.get("provider") or "Unknown").strip()
            event_id = int(ev.get("event_id") or 0)
            level = int(ev.get("level") or 3)
            if level not in (1, 2, 3):
                level = 3

            key = (provider.lower(), event_id, level)
            group_counts[key] = group_counts.get(key, 0) + 1

            raw_in_window.append(
                {
                    "dt_utc": dt_utc,
                    "log_name": log_name,
                    "provider": provider,
                    "event_id": event_id,
                    "level": level,
                    "record_id": ev.get("record_id"),
                    "process_id": ev.get("process_id"),
                    "message": str(ev.get("message") or "").strip(),
                    "properties": ev.get("properties") or [],
                }
            )

    timeline_events: List[Dict[str, Any]] = []
    suppressed_noise_count = 0

    for ev in raw_in_window:
        provider = ev["provider"]
        event_id = ev["event_id"]
        level = ev["level"]
        cnt = group_counts.get((provider.lower(), event_id, level), 1)
        is_noise, noise_reason = rules.evaluate_noise(provider, event_id, level, cnt, cnt)

        if is_noise and not include_noise:
            suppressed_noise_count += 1
            continue

        if prov_q and prov_q not in provider.lower():
            continue
        if ev_set and event_id not in ev_set:
            continue

        props = ev["properties"]
        if isinstance(props, str):
            props = [props]
        message = ev["message"]
        target = rules.extract_target(provider, event_id, props, message)
        rule = rules.get_issue_rule(provider, event_id)
        category = (
            rule["category"]
            if rule and rule.get("category")
            else rules.infer_category(provider, ev["log_name"], message)
        )
        title = rules.format_issue_title(rule, provider, event_id, target)
        msg_trimmed = message[:600] + ("..." if len(message) > 600 else "")
        offset_seconds = round((ev["dt_utc"] - target_utc).total_seconds(), 2)

        entry_obj: Dict[str, Any] = {
            "timestamp": ev["dt_utc"].astimezone().isoformat(),
            "offset_seconds": offset_seconds,
            "log_name": ev["log_name"],
            "level": level,
            "level_label": LEVEL_LABELS.get(level, "Warning"),
            "category": category,
            "provider": provider,
            "event_id": event_id,
            "target": target,
            "is_noise": is_noise,
            "record_id": ev["record_id"],
            "process_id": ev["process_id"],
            "title": title,
            "message": msg_trimmed,
        }
        if is_noise and noise_reason:
            entry_obj["noise_reason"] = noise_reason

        timeline_events.append((ev["dt_utc"], entry_obj))

    timeline_events.sort(key=lambda pair: pair[0])
    ordered = [pair[1] for pair in timeline_events]
    if top is not None and top >= 0:
        ordered = ordered[:top]

    return {
        "mode": "around",
        "target_timestamp": target_utc.astimezone().isoformat(),
        "window_minutes": window_minutes,
        "window_start": start_utc.astimezone().isoformat(),
        "window_end": end_utc.astimezone().isoformat(),
        "total_matched": len(ordered),
        "suppressed_noise_in_window": suppressed_noise_count,
        "events": ordered,
    }


def build_causal_timeline_from_report(
    report: Dict[str, Any],
    target_utc: datetime,
    window_minutes: float = 2.0,
    include_noise: bool = False,
    provider_filter: Optional[str] = None,
    event_ids: Optional[Iterable[int]] = None,
    top: Optional[int] = None,
) -> Dict[str, Any]:
    """Offline fallback for --around when paired with --from-report."""
    delta = timedelta(minutes=float(window_minutes))
    start_utc = target_utc - delta
    end_utc = target_utc + delta
    start_sec = int(start_utc.timestamp())
    end_sec = int(end_utc.timestamp())
    prov_q = (provider_filter or "").strip().lower()
    ev_set: Optional[Set[int]] = set(int(x) for x in event_ids) if event_ids else None

    pool = list(report.get("issues") or [])
    if include_noise:
        pool.extend(report.get("noise_issues") or [])

    suppressed_noise = 0
    if not include_noise:
        for n in report.get("noise_issues") or []:
            ts_list = n.get("occurrence_timestamps") or []
            suppressed_noise += sum(1 for t in ts_list if start_sec <= int(t) <= end_sec)

    collected: List[Tuple[datetime, Dict[str, Any]]] = []
    for item in pool:
        provider = str(item.get("provider") or "")
        event_id = int(item.get("event_id") or 0)
        if prov_q and prov_q not in provider.lower():
            continue
        if ev_set and event_id not in ev_set:
            continue

        occ_by_epoch: Dict[int, Dict[str, Any]] = {}
        for occ in item.get("recent_occurrences") or []:
            dt = _parse_iso_utc(str(occ.get("timestamp") or ""))
            if dt is not None:
                occ_by_epoch[int(dt.timestamp())] = occ

        ts_list = item.get("occurrence_timestamps")
        if isinstance(ts_list, list):
            epochs = [int(t) for t in ts_list if start_sec <= int(t) <= end_sec]
        else:
            epochs = [
                ep for ep in occ_by_epoch.keys() if start_sec <= ep <= end_sec
            ]

        for ep in epochs:
            occ = occ_by_epoch.get(ep)
            dt = _parse_iso_utc(str(occ.get("timestamp"))) if occ else datetime.fromtimestamp(ep, tz=timezone.utc)
            if dt is None:
                continue
            msg = str((occ.get("message") if occ else item.get("sample_message")) or "").strip()
            if len(msg) > 600:
                msg = msg[:597] + "..."
            collected.append(
                (
                    dt,
                    {
                        "timestamp": dt.astimezone().isoformat(),
                        "offset_seconds": round((dt - target_utc).total_seconds(), 2),
                        "log_name": item.get("log_name"),
                        "level": item.get("windows_level"),
                        "level_label": item.get("windows_level_label"),
                        "category": item.get("category"),
                        "provider": provider,
                        "event_id": event_id,
                        "target": item.get("target"),
                        "is_noise": bool(item.get("is_noise")),
                        "record_id": occ.get("record_id") if occ else None,
                        "process_id": occ.get("process_id") if occ else None,
                        "title": item.get("title"),
                        "message": msg,
                    },
                )
            )

    collected.sort(key=lambda pair: pair[0])
    ordered = [pair[1] for pair in collected]
    if top is not None and top >= 0:
        ordered = ordered[:top]

    return {
        "mode": "around",
        "source": "report_snapshot",
        "target_timestamp": target_utc.astimezone().isoformat(),
        "window_minutes": window_minutes,
        "window_start": start_utc.astimezone().isoformat(),
        "window_end": end_utc.astimezone().isoformat(),
        "total_matched": len(ordered),
        "suppressed_noise_in_window": suppressed_noise,
        "events": ordered,
    }


def build_report_diff(
    baseline_report: Dict[str, Any],
    current_report: Dict[str, Any],
    min_severity: Optional[str] = None,
    top: Optional[int] = None,
) -> Dict[str, Any]:
    """Compare two eventlog_report snapshots and report new, spiking, and resolved issues."""
    min_rank = SEVERITY_RANK.get((min_severity or "").lower(), 0)

    def _passes_sev(item: Dict[str, Any]) -> bool:
        if not min_rank:
            return True
        return SEVERITY_RANK.get(str(item.get("severity") or "").lower(), 0) >= min_rank

    base_map = {i["id"]: i for i in (baseline_report.get("issues") or []) if i.get("id")}
    curr_map = {i["id"]: i for i in (current_report.get("issues") or []) if i.get("id")}

    new_issues: List[Dict[str, Any]] = []
    resolved_issues: List[Dict[str, Any]] = []
    changed_issues: List[Dict[str, Any]] = []

    for issue_id, curr in curr_map.items():
        if not _passes_sev(curr):
            continue
        if issue_id not in base_map:
            new_issues.append(_slim_issue(curr))
        else:
            prev = base_map[issue_id]
            old_cnt = int(prev.get("count") or 0)
            new_cnt = int(curr.get("count") or 0)
            old_score = int(prev.get("priority_score") or 0)
            new_score = int(curr.get("priority_score") or 0)
            if new_cnt != old_cnt or new_score != old_score:
                delta_cnt = new_cnt - old_cnt
                delta_score = new_score - old_score
                if delta_cnt > 0:
                    trend = "spiking"
                elif delta_cnt < 0:
                    trend = "cooling"
                else:
                    trend = "score_changed"

                changed_entry = _slim_issue(curr)
                changed_entry.update(
                    {
                        "old_count": old_cnt,
                        "new_count": new_cnt,
                        "delta_count": delta_cnt,
                        "old_score": old_score,
                        "new_score": new_score,
                        "delta_score": delta_score,
                        "trend": trend,
                    }
                )
                changed_issues.append(changed_entry)

    for issue_id, prev in base_map.items():
        if issue_id not in curr_map and _passes_sev(prev):
            resolved_issues.append(_slim_issue(prev))

    new_issues.sort(key=lambda x: (-int(x.get("priority_score") or 0), -int(x.get("count") or 0)))
    resolved_issues.sort(key=lambda x: (-int(x.get("priority_score") or 0), -int(x.get("count") or 0)))
    changed_issues.sort(key=lambda x: (-int(x.get("delta_count") or 0), -int(x.get("new_score") or 0)))

    if top is not None and top >= 0:
        new_issues = new_issues[:top]
        resolved_issues = resolved_issues[:top]
        changed_issues = changed_issues[:top]

    base_stats = baseline_report.get("stats") or {}
    curr_stats = current_report.get("stats") or {}
    base_health = int(base_stats.get("health_score") or 0)
    curr_health = int(curr_stats.get("health_score") or 0)

    return {
        "mode": "diff",
        "summary": {
            "baseline_generated_at": (baseline_report.get("meta") or {}).get("generated_at"),
            "current_generated_at": (current_report.get("meta") or {}).get("generated_at"),
            "health_score_before": base_health,
            "health_score_after": curr_health,
            "health_score_delta": curr_health - base_health,
            "new_count": len(new_issues),
            "resolved_count": len(resolved_issues),
            "spiking_count": sum(1 for c in changed_issues if c.get("trend") == "spiking"),
            "cooling_count": sum(1 for c in changed_issues if c.get("trend") == "cooling"),
        },
        "new_issues": new_issues,
        "changed_issues": changed_issues,
        "resolved_issues": resolved_issues,
    }


def redact_payload(
    obj: Any,
    computer_name: Optional[str] = None,
    username: Optional[str] = None,
) -> Any:
    """Recursively mask computer name, Windows usernames, user paths, and SIDs."""
    sid_re = re.compile(r"S-1-5-21-\d+(?:-\d+)+", re.IGNORECASE)
    user_path_re = re.compile(r"([A-Za-z]:\\Users\\)([^\\/\s\"']+)", re.IGNORECASE)
    host_re = (
        re.compile(rf"(?<![A-Za-z0-9_]){re.escape(computer_name)}(?![A-Za-z0-9_])", re.IGNORECASE)
        if computer_name and len(computer_name) >= 2
        else None
    )
    user_re = (
        re.compile(rf"(?<![A-Za-z0-9_]){re.escape(username)}(?![A-Za-z0-9_])", re.IGNORECASE)
        if username and len(username) >= 3
        else None
    )

    def _redact_str(text: str) -> str:
        out = sid_re.sub("[REDACTED_SID]", text)
        out = user_path_re.sub(r"\1[REDACTED_USER]", out)
        if host_re:
            out = host_re.sub("[REDACTED_HOST]", out)
        if user_re:
            out = user_re.sub("[REDACTED_USER]", out)
        return out

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _redact_str(node)
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    return _walk(obj)


def format_markdown(payload: Dict[str, Any]) -> str:
    """Render compact, agent-readable Markdown for query, around, or diff payloads."""
    mode = payload.get("mode")

    if mode == "around":
        lines = [
            "## Windows Event Log — Causal Timeline",
            f"- **Target:** `{payload.get('target_timestamp')}` (±{payload.get('window_minutes')}m)",
            f"- **Window:** `{payload.get('window_start')}` → `{payload.get('window_end')}`",
            f"- **Events matched:** {payload.get('total_matched')} (suppressed noise in window: {payload.get('suppressed_noise_in_window')})",
            "",
        ]
        events = payload.get("events") or []
        if not events:
            lines.append("_No actionable events found in this window._")
            return "\n".join(lines)

        lines.append("| Offset | Timestamp | Log | Level | Provider (ID) | Title / Message |")
        lines.append("| ---: | --- | --- | --- | --- | --- |")
        for ev in events:
            msg = str(ev.get("message") or "").replace("\n", " ").replace("|", "\\|")
            if len(msg) > 140:
                msg = msg[:137] + "..."
            title = str(ev.get("title") or "").replace("|", "\\|")
            lines.append(
                f"| {ev.get('offset_seconds'):+g}s | `{ev.get('timestamp')}` | {ev.get('log_name')} | "
                f"{ev.get('level_label')} | {ev.get('provider')} ({ev.get('event_id')}) | "
                f"**{title}** — {msg} |"
            )
        return "\n".join(lines)

    if mode == "diff":
        s = payload.get("summary") or {}
        lines = [
            "## Windows Event Log — Snapshot Diff",
            f"- **Baseline:** `{s.get('baseline_generated_at')}` (Health: {s.get('health_score_before')}/100)",
            f"- **Current:** `{s.get('current_generated_at')}` (Health: {s.get('health_score_after')}/100, Δ {s.get('health_score_delta'):+d})",
            f"- **Summary:** {s.get('new_count')} new · {s.get('spiking_count')} spiking · {s.get('cooling_count')} cooling · {s.get('resolved_count')} resolved",
            "",
        ]
        for heading, key in (
            ("### New Issues", "new_issues"),
            ("### Changed / Spiking Issues", "changed_issues"),
            ("### Resolved Issues", "resolved_issues"),
        ):
            items = payload.get(key) or []
            if not items:
                continue
            lines.append(heading)
            for item in items:
                extra = ""
                if "delta_count" in item:
                    extra = f" (count {item['old_count']}→{item['new_count']}, {item['delta_count']:+d})"
                lines.append(
                    f"- **[{str(item.get('severity')).upper()} {item.get('priority_score')}]** "
                    f"{item.get('title')}{extra} — `{item.get('provider')} ID {item.get('event_id')}`"
                )
            lines.append("")
        if not (payload.get("new_issues") or payload.get("changed_issues") or payload.get("resolved_issues")):
            lines.append("_No differences detected between snapshots._")
        return "\n".join(lines).rstrip()

    # Default: query / full report
    meta = payload.get("meta") or {}
    stats = payload.get("stats") or {}
    issues = payload.get("issues") or []
    lines = [
        "## Windows Event Log — Triage Summary",
        f"- **Host:** `{meta.get('computer_name')}` · **Health:** {stats.get('health_score')}/100 ({stats.get('health_status')})",
        f"- **Raw Events:** {stats.get('total_raw_events')} · **Noise Filtered:** {stats.get('suppressed_noise_events')} ({stats.get('noise_reduction_pct')}%)",
        f"- **Matched Actionable Groups:** {len(issues)}",
        "",
    ]
    if not issues:
        lines.append("_No actionable issues matched the current query._")
        return "\n".join(lines)

    for idx, item in enumerate(issues, start=1):
        cnt = item.get("count_in_range")
        cnt_label = f"{cnt}x in range / {item.get('count')}x total" if cnt is not None else f"{item.get('count')}x"
        lines.append(
            f"{idx}. **[{str(item.get('severity')).upper()} · {item.get('priority_score')}/100]** "
            f"{item.get('title')} ({cnt_label})"
        )
        lines.append(
            f"   - Source: `{item.get('log_name')}` / `{item.get('provider')}` (ID {item.get('event_id')}) · Last: `{item.get('last_seen_in_range') or item.get('last_seen')}`"
        )
        if item.get("summary"):
            lines.append(f"   - Summary: {item.get('summary')}")
        sysint = item.get("sysinternals")
        if isinstance(sysint, dict) and sysint:
            if sysint.get("missing_binary_warning"):
                lines.append(
                    f"   - Sysinternals: **MISSING BINARY** (`{sysint.get('image_path') or 'unknown'}` in `{sysint.get('entry_location')}`)"
                )
            else:
                parts = []
                if sysint.get("verified"):
                    parts.append(f"Verified: {sysint['verified']}")
                if sysint.get("signer"):
                    parts.append(f"Signer: {sysint['signer']}")
                if sysint.get("file_version"):
                    parts.append(f"v{sysint['file_version']}")
                if sysint.get("image_path"):
                    parts.append(f"`{sysint['image_path']}`")
                if parts:
                    lines.append(f"   - Sysinternals: {' · '.join(parts)}")
        checks = item.get("what_to_check") or []
        if checks:
            lines.append(f"   - Check: {checks[0]}")
    return "\n".join(lines)
