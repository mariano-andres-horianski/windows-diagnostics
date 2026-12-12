"""Opt-in read-only Microsoft Sysinternals integration and automated downloader.

Provides:
- Binary discovery in ./tools/sysinternals/, custom dirs, or PATH.
- Explicit --download-sysinternals helper fetching official Autoruns.zip and
  Sigcheck.zip over HTTPS and verifying Microsoft Authenticode signatures.
- Read-only CSV execution & parsing for autorunsc and sigcheck.
- Read-only detection of Microsoft-Windows-Sysmon/Operational log.
- Issue enrichment attaching structured `sysinternals` metadata and concise
  `what_to_check` notes without altering the webpage schema.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_SYSINTERNALS_DIR = Path(__file__).resolve().parent / "tools" / "sysinternals"

SYSINTERNALS_PACKAGES: Dict[str, Dict[str, Any]] = {
    "autoruns": {
        "url": "https://download.sysinternals.com/files/Autoruns.zip",
        "allowlist": {"autorunsc64.exe", "autorunsc.exe", "eula.txt"},
    },
    "sigcheck": {
        "url": "https://download.sysinternals.com/files/Sigcheck.zip",
        "allowlist": {"sigcheck64.exe", "sigcheck.exe", "eula.txt"},
    },
}

TOOL_CANDIDATES: Dict[str, Tuple[str, ...]] = {
    "autorunsc": ("autorunsc64.exe", "autorunsc.exe"),
    "sigcheck": ("sigcheck64.exe", "sigcheck.exe"),
}

_WIN_BIN_PATH_RE = re.compile(
    r'([A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]+\.(?:exe|dll|sys))',
    re.IGNORECASE,
)


def decode_windows_cli_bytes(raw: bytes) -> str:
    """Decode raw bytes from Windows CLI tools (handles UTF-16LE/BE BOM, UTF-8, cp1252)."""
    if not raw:
        return ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    # Heuristic for UTF-16 without BOM
    sample = raw[:200]
    if b"\x00" in sample:
        try:
            return raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
        except Exception:
            pass
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def find_sysinternals_binaries(custom_dir: Optional[Path] = None) -> Dict[str, Optional[Path]]:
    """Locate autorunsc and sigcheck executables in custom_dir, ./tools/sysinternals, or PATH."""
    search_dirs: List[Path] = []
    if custom_dir is not None:
        search_dirs.append(Path(custom_dir).resolve())
    if DEFAULT_SYSINTERNALS_DIR not in search_dirs:
        search_dirs.append(DEFAULT_SYSINTERNALS_DIR)

    found: Dict[str, Optional[Path]] = {"autorunsc": None, "sigcheck": None}
    for tool_key, names in TOOL_CANDIDATES.items():
        for folder in search_dirs:
            if not folder.is_dir():
                continue
            for exe_name in names:
                candidate = folder / exe_name
                if candidate.is_file():
                    found[tool_key] = candidate
                    break
            if found[tool_key] is not None:
                break

        if found[tool_key] is None:
            for exe_name in names:
                which_hit = shutil.which(exe_name)
                if which_hit:
                    found[tool_key] = Path(which_hit)
                    break

    return found


def extract_allowlisted_from_zip(
    zip_path: Path,
    staging_dir: Path,
    allowlist: Iterable[str],
) -> List[Path]:
    """Safely extract only allowlisted basenames from a zip archive (prevents zip-slip)."""
    allowed_lower = {name.lower() for name in allowlist}
    staging_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[Path] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            # Strip any directory traversal components
            basename = Path(member.filename.replace("\\", "/")).name
            if not basename or basename.lower() not in allowed_lower:
                continue
            dest = (staging_dir / basename).resolve()
            if dest.parent != staging_dir.resolve():
                continue
            with zf.open(member, "r") as src, dest.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted.append(dest)

    return extracted


def verify_microsoft_signature(exe_path: Path) -> Tuple[bool, str]:
    """Verify via PowerShell Get-AuthenticodeSignature that exe_path is signed by Microsoft."""
    quoted = str(exe_path).replace("'", "''")
    ps_cmd = (
        f"$sig = Get-AuthenticodeSignature -LiteralPath '{quoted}'; "
        "$subj = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }; "
        "@{ Status = [string]$sig.Status; Subject = [string]$subj } | ConvertTo-Json -Compress"
    )
    proc = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_cmd,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return False, f"Authenticode check failed: {(proc.stderr or proc.stdout).strip()}"
    try:
        info = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        return False, f"Could not parse Authenticode output: {exc}"

    status = str(info.get("Status") or "")
    subject = str(info.get("Subject") or "")
    if status != "Valid" or "microsoft" not in subject.lower():
        return False, f"Untrusted signature (Status={status}, Subject={subject})"
    return True, subject


def download_sysinternals(
    dest_dir: Optional[Path] = None,
    verify_signatures: bool = True,
) -> Dict[str, Any]:
    """Download official Autoruns & Sigcheck zips over HTTPS and verify Microsoft signatures."""
    target_dir = Path(dest_dir).resolve() if dest_dir else DEFAULT_SYSINTERNALS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    downloaded_files: List[str] = []
    verified_executables: Dict[str, str] = {}
    errors: List[str] = []

    with tempfile.TemporaryDirectory(prefix="sysinternals_dl_") as tmpdir:
        tmp_path = Path(tmpdir)
        for pkg_name, pkg in SYSINTERNALS_PACKAGES.items():
            url = str(pkg["url"])
            if not url.lower().startswith("https://"):
                errors.append(f"Rejected non-HTTPS URL for {pkg_name}: {url}")
                continue

            zip_file = tmp_path / f"{pkg_name}.zip"
            staging = tmp_path / f"stage_{pkg_name}"
            try:
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "EventLogTriage-SysinternalsFetcher/1.0"},
                )
                with urllib.request.urlopen(req, timeout=30) as resp, zip_file.open("wb") as out_f:
                    shutil.copyfileobj(resp, out_f)
            except Exception as exc:
                errors.append(f"Download failed for {pkg_name} ({url}): {exc}")
                continue

            try:
                extracted = extract_allowlisted_from_zip(zip_file, staging, pkg["allowlist"])
            except Exception as exc:
                errors.append(f"Extraction failed for {pkg_name}: {exc}")
                continue

            pkg_ok = True
            for fpath in extracted:
                if fpath.suffix.lower() == ".exe" and verify_signatures:
                    ok, detail = verify_microsoft_signature(fpath)
                    if not ok:
                        errors.append(f"Signature verification failed for {fpath.name}: {detail}")
                        pkg_ok = False
                        break
                    verified_executables[fpath.name] = detail

            if not pkg_ok:
                continue

            for fpath in extracted:
                dest_file = target_dir / fpath.name
                shutil.copy2(fpath, dest_file)
                downloaded_files.append(str(dest_file))

    return {
        "mode": "download_sysinternals",
        "destination": str(target_dir),
        "downloaded_files": downloaded_files,
        "verified_executables": verified_executables,
        "errors": errors,
        "success": len(errors) == 0 and len(downloaded_files) > 0,
    }


def _extract_csv_from_text(text: str, required_columns: Tuple[str, ...]) -> List[Dict[str, str]]:
    lines = text.splitlines()
    header_idx = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if all(col.lower() in lower for col in required_columns):
            header_idx = idx
            break
    if header_idx is None:
        return []

    csv_body = "\n".join(lines[header_idx:])
    reader = csv.DictReader(io.StringIO(csv_body))
    rows: List[Dict[str, str]] = []
    for row in reader:
        cleaned: Dict[str, str] = {}
        for k, v in row.items():
            if k is None:
                continue
            cleaned[k.strip()] = (v or "").strip()
        if cleaned:
            rows.append(cleaned)
    return rows


def parse_autorunsc_csv(csv_text: str) -> List[Dict[str, Any]]:
    """Parse autorunsc CSV output into normalized dictionaries."""
    raw_rows = _extract_csv_from_text(csv_text, ("Entry", "Image Path"))
    entries: List[Dict[str, Any]] = []
    for row in raw_rows:
        image_path = row.get("Image Path", "")
        lower_img = image_path.lower()
        missing_binary = lower_img.startswith("file not found:")
        cleaned_path = re.sub(r"^File not found:\s*", "", image_path, flags=re.IGNORECASE).strip()

        entries.append(
            {
                "entry": row.get("Entry", ""),
                "entry_location": row.get("Entry Location", ""),
                "category": row.get("Category", ""),
                "description": row.get("Description", ""),
                "signer": row.get("Signer", ""),
                "company": row.get("Company", ""),
                "image_path": cleaned_path,
                "raw_image_path": image_path,
                "version": row.get("Version", ""),
                "enabled": row.get("Enabled", ""),
                "launch_string": row.get("Launch String", ""),
                "missing_binary": missing_binary,
            }
        )
    return entries


def parse_sigcheck_csv(csv_text: str) -> List[Dict[str, Any]]:
    """Parse sigcheck CSV output into normalized dictionaries."""
    raw_rows = _extract_csv_from_text(csv_text, ("Path", "Verified"))
    parsed: List[Dict[str, Any]] = []
    for row in raw_rows:
        parsed.append(
            {
                "path": row.get("Path", ""),
                "verified": row.get("Verified", ""),
                "date": row.get("Date", ""),
                "publisher": row.get("Publisher", ""),
                "company": row.get("Company", ""),
                "description": row.get("Description", ""),
                "product": row.get("Product", ""),
                "prod_version": row.get("Prod version", ""),
                "file_version": row.get("File version", ""),
                "machine_type": row.get("MachineType", ""),
            }
        )
    return parsed


def run_autorunsc(exe_path: Path, timeout: int = 45) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Run autorunsc.exe in read-only mode (Services, Drivers, Scheduled Tasks, Logon)."""
    cmd = [str(exe_path), "-accepteula", "-nobanner", "-a", "sdtl", "-c", "-s"]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    except Exception as exc:
        return [], f"autorunsc failed: {exc}"

    text = decode_windows_cli_bytes(proc.stdout)
    entries = parse_autorunsc_csv(text)
    if proc.returncode != 0 and not entries:
        err = decode_windows_cli_bytes(proc.stderr).strip() or f"exit code {proc.returncode}"
        return [], f"autorunsc error: {err}"
    return entries, None


def run_sigcheck(
    exe_path: Path,
    file_paths: Sequence[str],
    timeout: int = 30,
) -> Tuple[Dict[str, Dict[str, Any]], Optional[str]]:
    """Run sigcheck.exe in read-only mode against up to 20 unique existing file paths."""
    unique_paths: List[str] = []
    seen_lower: Set[str] = set()
    for p in file_paths:
        norm = str(p).strip().strip('"')
        if not norm:
            continue
        key = norm.lower()
        if key in seen_lower:
            continue
        if Path(norm).is_file():
            seen_lower.add(key)
            unique_paths.append(norm)
        if len(unique_paths) >= 20:
            break

    results: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []
    for target in unique_paths:
        cmd = [str(exe_path), "-accepteula", "-nobanner", "-q", "-c", target]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
            text = decode_windows_cli_bytes(proc.stdout)
            rows = parse_sigcheck_csv(text)
            if rows:
                results[target.lower()] = rows[0]
        except Exception as exc:
            errors.append(f"{Path(target).name}: {exc}")

    return results, ("; ".join(errors) if errors else None)


def detect_sysmon_log() -> Dict[str, Any]:
    """Check (read-only) whether Microsoft-Windows-Sysmon/Operational exists and is enabled."""
    ps_cmd = (
        "$log = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue; "
        "if ($null -eq $log) { @{ detected = $false; enabled = $false; record_count = 0 } | ConvertTo-Json -Compress } "
        "else { @{ detected = $true; enabled = [bool]$log.IsEnabled; record_count = [int]$log.RecordCount } | ConvertTo-Json -Compress }"
    )
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_cmd,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            if isinstance(data, dict):
                return {
                    "detected": bool(data.get("detected")),
                    "enabled": bool(data.get("enabled")),
                    "record_count": int(data.get("record_count") or 0),
                }
    except Exception:
        pass
    return {"detected": False, "enabled": False, "record_count": 0}


def extract_paths_from_issue(issue: Dict[str, Any]) -> List[str]:
    """Extract Windows .exe/.dll/.sys paths from an issue's messages (app binaries prioritized)."""
    texts: List[str] = [str(issue.get("sample_message") or "")]
    for occ in (issue.get("recent_occurrences") or [])[:3]:
        texts.append(str(occ.get("message") or ""))

    raw_hits: List[str] = []
    seen: Set[str] = set()
    for text in texts:
        for match in _WIN_BIN_PATH_RE.findall(text):
            cleaned = match.strip().rstrip(".,;:")
            low = cleaned.lower()
            if low not in seen:
                seen.add(low)
                raw_hits.append(cleaned)

    def _priority(p: str) -> Tuple[int, int]:
        low = p.lower()
        is_sys_dll = 1 if ("\\windows\\system32\\" in low and low.endswith(".dll")) else 0
        is_exe = 0 if low.endswith(".exe") else 1
        return (is_sys_dll, is_exe)

    raw_hits.sort(key=_priority)
    return raw_hits[:3]


def _target_aliases(target: Optional[str]) -> List[str]:
    if not target:
        return []
    t = str(target).strip()
    aliases = [t.lower()]
    # Extract short service name from e.g. "Google Update Servicio (gupdate)"
    paren = re.search(r"\(([^()]{2,64})\)\s*$", t)
    if paren:
        aliases.append(paren.group(1).strip().lower())
    return aliases


def match_autorunsc_entry(
    issue: Dict[str, Any],
    entries: Sequence[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Find the best autorunsc entry matching the issue's target or extracted executable."""
    if not entries:
        return None
    aliases = _target_aliases(issue.get("target"))
    extracted_paths = extract_paths_from_issue(issue)
    exe_names = {Path(p).name.lower() for p in extracted_paths}

    for alias in aliases:
        for entry in entries:
            if entry["entry"].lower() == alias:
                return entry

    for alias in aliases:
        if len(alias) < 3:
            continue
        for entry in entries:
            img_name = Path(entry["image_path"]).name.lower() if entry["image_path"] else ""
            if img_name == alias or (alias in entry["entry"].lower()) or (alias in entry["launch_string"].lower()):
                return entry

    for exe_name in exe_names:
        for entry in entries:
            img_name = Path(entry["image_path"]).name.lower() if entry["image_path"] else ""
            if img_name == exe_name:
                return entry

    return None


def enrich_report_with_sysinternals(
    report: Dict[str, Any],
    custom_dir: Optional[Path] = None,
    sysmon_status: Optional[Dict[str, Any]] = None,
    binaries_override: Optional[Dict[str, Optional[Path]]] = None,
    autorunsc_runner=run_autorunsc,
    sigcheck_runner=run_sigcheck,
) -> Dict[str, Any]:
    """Enrich actionable issues with read-only autorunsc and sigcheck diagnostics."""
    bins = binaries_override if binaries_override is not None else find_sysinternals_binaries(custom_dir)
    autorunsc_path = bins.get("autorunsc")
    sigcheck_path = bins.get("sigcheck")

    autorunsc_entries: List[Dict[str, Any]] = []
    autorunsc_err: Optional[str] = None
    if autorunsc_path:
        autorunsc_entries, autorunsc_err = autorunsc_runner(autorunsc_path)

    issues = report.get("issues") or []
    matched_autorunsc: Dict[str, Dict[str, Any]] = {}
    issue_paths_map: Dict[str, List[str]] = {}
    sigcheck_candidates: List[str] = []

    for issue in issues:
        issue_id = str(issue.get("id") or "")
        paths = extract_paths_from_issue(issue)
        issue_paths_map[issue_id] = paths
        ar_match = match_autorunsc_entry(issue, autorunsc_entries) if autorunsc_entries else None
        if ar_match:
            matched_autorunsc[issue_id] = ar_match
            if ar_match.get("image_path") and not ar_match.get("missing_binary"):
                sigcheck_candidates.append(ar_match["image_path"])
        sigcheck_candidates.extend(paths)

    sigcheck_map: Dict[str, Dict[str, Any]] = {}
    sigcheck_err: Optional[str] = None
    if sigcheck_path and sigcheck_candidates:
        sigcheck_map, sigcheck_err = sigcheck_runner(sigcheck_path, sigcheck_candidates)

    enriched_count = 0
    for issue in issues:
        issue_id = str(issue.get("id") or "")
        ar_match = matched_autorunsc.get(issue_id)
        paths = issue_paths_map.get(issue_id) or []

        sc_match: Optional[Dict[str, Any]] = None
        if ar_match and ar_match.get("image_path"):
            sc_match = sigcheck_map.get(ar_match["image_path"].lower())
        if sc_match is None:
            for p in paths:
                if p.lower() in sigcheck_map:
                    sc_match = sigcheck_map[p.lower()]
                    break

        if not ar_match and not sc_match:
            continue

        enriched_count += 1
        sources: List[str] = []
        if ar_match:
            sources.append("autorunsc")
        if sc_match:
            sources.append("sigcheck")

        image_path = (sc_match or {}).get("path") or (ar_match or {}).get("image_path") or None
        binary_exists: Optional[bool] = None
        if ar_match and ar_match.get("missing_binary"):
            binary_exists = False
        elif image_path:
            binary_exists = Path(image_path).is_file()

        verified = (sc_match or {}).get("verified") or None
        signer = (sc_match or {}).get("publisher") or (ar_match or {}).get("signer") or None
        company = (sc_match or {}).get("company") or (ar_match or {}).get("company") or None
        file_version = (sc_match or {}).get("file_version") or (ar_match or {}).get("version") or None

        sysint_info: Dict[str, Any] = {
            "sources": sources,
            "binary_exists": binary_exists,
            "image_path": image_path,
            "entry_location": (ar_match or {}).get("entry_location") or None,
            "enabled": (ar_match or {}).get("enabled") or None,
            "verified": verified,
            "signer": signer,
            "company": company,
            "file_version": file_version,
            "missing_binary_warning": bool(ar_match and ar_match.get("missing_binary")),
        }
        # Keep only informative non-None entries (plus booleans)
        issue["sysinternals"] = {
            k: v for k, v in sysint_info.items() if v is not None and v != ""
        }

        # Add concise read-only note to what_to_check so the existing drawer surfaces it
        checks = list(issue.get("what_to_check") or [])
        if sysint_info["missing_binary_warning"]:
            note = (
                f"[Sysinternals autorunsc] Binary missing on disk ({image_path or 'unknown path'}) "
                f"in '{sysint_info['entry_location']}' — likely an orphaned service/task."
            )
        else:
            parts = []
            if verified:
                parts.append(f"Signature: {verified}")
            if signer:
                parts.append(f"Signer: {signer}")
            if file_version:
                parts.append(f"Version: {file_version}")
            if image_path:
                parts.append(f"Path: {image_path}")
            note = f"[Sysinternals {'/'.join(sources)}] " + " | ".join(parts)

        if note and not any(c.startswith("[Sysinternals") for c in checks):
            checks.insert(0, note)
            issue["what_to_check"] = checks

    meta = report.setdefault("meta", {})
    sysint_meta: Dict[str, Any] = {
        "enabled": True,
        "autorunsc": {
            "found": autorunsc_path is not None,
            "path": str(autorunsc_path) if autorunsc_path else None,
            "entries_indexed": len(autorunsc_entries),
            "error": autorunsc_err,
        },
        "sigcheck": {
            "found": sigcheck_path is not None,
            "path": str(sigcheck_path) if sigcheck_path else None,
            "files_checked": len(sigcheck_map),
            "error": sigcheck_err,
        },
        "sysmon_log": sysmon_status,
        "enriched_issue_count": enriched_count,
    }
    if autorunsc_path is None and sigcheck_path is None:
        sysint_meta["hint"] = (
            "Sysinternals CLI binaries not found. Run 'python collect_events.py --download-sysinternals' "
            "or place autorunsc64.exe / sigcheck64.exe in tools/sysinternals/ or PATH."
        )
    meta["sysinternals"] = sysint_meta
    return report
