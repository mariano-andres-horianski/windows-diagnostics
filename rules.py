"""Curated triage knowledge base for Windows Event Log analysis.

Provides pure-Python category mappings, known benign noise suppression rules,
target-entity extraction from positional event properties, and plain-English
diagnostic guidance for common Windows errors and warnings.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

CATEGORIES: Tuple[str, ...] = (
    "Hardware & Storage",
    "System Stability & Crashes",
    "Drivers & Kernel",
    "Services & Startup",
    "Applications",
    "Security & Firmware",
    "Updates & Backup",
    "Network & Virtualization",
    "Other",
)


def _clean_target(value: Any) -> Optional[str]:
    """Normalize an extracted target string and reject empty or numeric-only noise."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    # Reject bare numbers, hex codes, or single punctuation characters
    if re.fullmatch(r"[-+]?\d+", text) or re.fullmatch(r"0x[0-9a-fA-F]+", text):
        return None
    if len(text) > 120:
        text = text[:117] + "..."
    return text


def _extract_exe_or_name_from_props(properties: List[str]) -> Optional[str]:
    """Search property list for an executable name, file path, or display name."""
    for prop in properties:
        val = str(prop).strip()
        if not val or re.fullmatch(r"[-+]?\d+", val):
            continue
        if "\\" in val or "/" in val:
            base = val.replace("/", "\\").rsplit("\\", 1)[-1].strip()
            if base:
                return _clean_target(base)
        if ".exe" in val.lower() or len(val) > 3:
            return _clean_target(val)
    return None


def extract_target(
    provider: str,
    event_id: int,
    properties: Optional[List[str]] = None,
    message: str = "",
) -> Optional[str]:
    """Extract the primary affected entity (service, app, volume, update) for grouping."""
    prov = (provider or "").strip().lower()
    props = [str(p) if p is not None else "" for p in (properties or [])]

    def prop_at(idx: int) -> Optional[str]:
        if 0 <= idx < len(props):
            return _clean_target(props[idx])
        return None

    if prov == "service control manager":
        if event_id == 7009:
            return prop_at(1)
        if event_id in {7000, 7001, 7022, 7023, 7024, 7031, 7034}:
            return prop_at(0)

    if prov in {"application error", "application hang"} and event_id in {1000, 1002}:
        return prop_at(0)

    if prov == "microsoft-windows-windowsupdateclient" and event_id in {20, 25}:
        return prop_at(1)

    if prov == "microsoft-windows-defrag" and event_id == 264:
        return prop_at(1)

    if prov in {"disk", "ntfs", "storahci", "stornvme"}:
        candidate = prop_at(0)
        if candidate:
            return candidate

    if prov == "microsoft-windows-restartmanager" and event_id == 10006:
        candidate = _extract_exe_or_name_from_props(props)
        if candidate:
            return candidate
        if message:
            m = re.search(r"([A-Za-z0-9_.\- ]+\.exe)", message, re.IGNORECASE)
            if m:
                return _clean_target(m.group(1))

    if prov == ".net runtime" and event_id == 1026 and message:
        m = re.search(r"(?:Application|Aplicación):\s*([^\r\n]+)", message, re.IGNORECASE)
        if m:
            base = m.group(1).strip().replace("/", "\\").rsplit("\\", 1)[-1]
            return _clean_target(base)

    return None


# Noise rules: key is (provider_lower, event_id).
# Value dict supports:
#   levels: optional set of numeric Windows levels (1=Critical, 2=Error, 3=Warning)
#   condition: optional callable(count, count_24h) -> bool
#   reason: plain-English explanation of why this event is usually benign noise
NOISE_RULES: Dict[Tuple[str, int], Dict[str, Any]] = {
    ("microsoft-windows-distributedcom", 10016): {
        "levels": {3},
        "reason": (
            "Microsoft documents DCOM Event 10016 as 'by design' in Windows 10/11. "
            "Components attempt activation with default permissions before falling back safely."
        ),
    },
    ("microsoft-windows-dns-client", 1014): {
        "levels": {3},
        "condition": lambda count, count_24h: count_24h < 15 and count < 300,
        "reason": (
            "Occasional transient DNS resolution timeout (common during sleep/wake, "
            "VPN toggles, or brief Wi-Fi transitions). Escalates if volume spikes."
        ),
    },
    ("microsoft-windows-kernel-pnp", 219): {
        "levels": {3},
        "reason": (
            "Benign driver load delay warning (often virtual or user-mode WUDFRd devices "
            "waiting briefly during boot)."
        ),
    },
    ("microsoft-windows-time-service", 134): {
        "levels": {3},
        "reason": "Routine transient NTP time-sync failure when offline or waking from sleep.",
    },
    ("microsoft-windows-time-service", 142): {
        "levels": {3},
        "reason": "Routine Windows Time service sync interruption during network changes.",
    },
    ("microsoft-windows-user device registration", 360): {
        "levels": {1, 2, 3},
        "reason": (
            "Routine Windows Hello / Microsoft Account device registration check on "
            "non-domain consumer PCs."
        ),
    },
    ("microsoft-windows-restartmanager", 10010): {
        "levels": {3},
        "reason": (
            "Routine installer notice indicating a running app could not be automatically "
            "restarted during an update."
        ),
    },
    ("microsoft-windows-security-spp", 16384): {
        "levels": {1, 2, 3},
        "reason": "Routine Software Protection Platform license re-evaluation schedule notice.",
    },
    ("microsoft-windows-security-spp", 16394): {
        "levels": {1, 2, 3},
        "reason": "Routine Software Protection Platform background scheduling chatter.",
    },
    ("esent", 455): {
        "levels": {1, 2, 3},
        "reason": "Known benign TileDataLayer / Windows Search database initialization noise.",
    },
    ("esent", 642): {
        "levels": {1, 2, 3},
        "reason": "Known benign ESENT database version/catalog noise in Windows Search.",
    },
    ("microsoft-windows-wlan-autoconfig", 4003): {
        "levels": {3},
        "condition": lambda count, count_24h: count_24h < 10,
        "reason": "Routine Wi-Fi AutoConfig disconnect/reconnect notice during normal roaming or sleep.",
    },
    ("microsoft-windows-appmodel-runtime", 65): {
        "levels": {1, 2, 3},
        "reason": "Routine UWP/Store app container teardown or state notice.",
    },
}


def evaluate_noise(
    provider: str,
    event_id: int,
    level: int,
    count: int,
    count_24h: int,
) -> Tuple[bool, Optional[str]]:
    """Determine if a grouped event should be suppressed as known benign noise."""
    key = ((provider or "").strip().lower(), int(event_id))
    rule = NOISE_RULES.get(key)
    if not rule:
        return False, None

    allowed_levels = rule.get("levels")
    if allowed_levels and level not in allowed_levels:
        return False, None

    cond: Optional[Callable[[int, int], bool]] = rule.get("condition")
    if cond is not None and not cond(count, count_24h):
        return False, None

    return True, rule["reason"]


# Curated issue guidance rules keyed by (provider_lower, Optional[event_id]).
# Use None as event_id for provider-wide rules (e.g., amdkmdag, kerberos).
ISSUE_RULES: Dict[Tuple[str, Optional[int]], Dict[str, Any]] = {
    # --- Hardware & Storage ---
    ("disk", 7): {
        "title_template": "Disk bad block detected on {target}",
        "fallback_title": "Disk bad block detected",
        "category": "Hardware & Storage",
        "impact_boost": 38,
        "summary": "Windows detected an unreadable/bad physical sector on a storage drive.",
        "what_to_check": [
            "Back up important data from the affected drive immediately.",
            "Inspect SMART health and reallocated sector counts with CrystalDiskInfo or vendor SSD tools.",
            "Run a read-only filesystem check (chkdsk without /f) to confirm if corruption exists.",
        ],
    },
    ("disk", 11): {
        "title_template": "Disk controller error on {target}",
        "fallback_title": "Disk controller error detected",
        "category": "Hardware & Storage",
        "impact_boost": 35,
        "summary": "The storage driver detected a controller or cable communication error.",
        "what_to_check": [
            "Check SATA/NVMe physical seating, cables, or USB enclosure connections.",
            "Check drive SMART attributes (especially UDMA CRC error count).",
            "Update motherboard storage/chipset drivers if errors correlate with heavy I/O.",
        ],
    },
    ("disk", 51): {
        "title_template": "Disk paging I/O warning on {target}",
        "fallback_title": "Disk paging I/O warning",
        "category": "Hardware & Storage",
        "impact_boost": 24,
        "summary": "A paging operation encountered an error while reading from or writing to disk.",
        "what_to_check": [
            "Monitor whether this coincides with external USB drive disconnects or sleep transitions.",
            "Check SMART health of the drive hosting your pagefile.",
        ],
    },
    ("disk", 55): {
        "title_template": "Disk structure issue on {target}",
        "fallback_title": "Disk file system structure warning",
        "category": "Hardware & Storage",
        "impact_boost": 32,
        "summary": "Corrupt disk or filesystem structure was reported by the storage stack.",
        "what_to_check": [
            "Verify drive health with SMART diagnostics before repairing filesystem metadata.",
            "Back up critical files before scheduling a disk check.",
        ],
    },
    ("disk", 153): {
        "title_template": "I/O operation retried on {target}",
        "fallback_title": "Storage I/O operation retried",
        "category": "Hardware & Storage",
        "impact_boost": 28,
        "summary": "A disk read/write timed out and had to be retried, often signaling a struggling drive or controller.",
        "what_to_check": [
            "Inspect drive latency and SMART wear indicators.",
            "Check PCIe/SATA power management settings or external drive cables.",
        ],
    },
    ("ntfs", 55): {
        "title_template": "NTFS filesystem corruption on {target}",
        "fallback_title": "NTFS filesystem corruption detected",
        "category": "Hardware & Storage",
        "impact_boost": 36,
        "summary": "Windows detected structural corruption in an NTFS volume.",
        "what_to_check": [
            "Check SMART health of the underlying drive first.",
            "Schedule an offline chkdsk scan on the affected volume when ready.",
        ],
    },
    ("ntfs", 98): {
        "title_template": "NTFS volume requires check: {target}",
        "fallback_title": "NTFS volume flagged for repair",
        "category": "Hardware & Storage",
        "impact_boost": 32,
        "summary": "The volume dirty bit was set due to corruption or unsafe dismount.",
        "what_to_check": [
            "Verify whether an unexpected power loss or USB removal occurred.",
            "Check volume status with 'fsutil dirty query' before scheduling repair.",
        ],
    },
    ("ntfs", 137): {
        "title_template": "NTFS transaction log reset on {target}",
        "fallback_title": "NTFS default transaction resource manager reset",
        "category": "Hardware & Storage",
        "impact_boost": 22,
        "summary": "NTFS encountered an error in its transaction log and had to reset recovery metadata.",
        "what_to_check": [
            "Verify no external drive was unplugged mid-write.",
            "Check disk health if this recurs on an internal drive.",
        ],
    },
    ("storahci", 129): {
        "title_template": "AHCI storage controller reset ({target})",
        "fallback_title": "AHCI storage controller reset",
        "category": "Hardware & Storage",
        "impact_boost": 30,
        "summary": "A SATA/AHCI device stopped responding and the controller issued a bus reset.",
        "what_to_check": [
            "Check SATA data/power cables and SSD firmware updates.",
            "Review Windows Link Power Management (HIPM/DIPM) if freezes accompany resets.",
        ],
    },
    ("stornvme", 129): {
        "title_template": "NVMe controller reset ({target})",
        "fallback_title": "NVMe storage controller reset",
        "category": "Hardware & Storage",
        "impact_boost": 32,
        "summary": "An NVMe SSD stopped responding within the timeout window and triggered a controller reset.",
        "what_to_check": [
            "Check NVMe SSD temperatures and firmware version via the manufacturer's tool.",
            "Verify M.2 slot seating and motherboard BIOS/chipset updates.",
        ],
    },
    ("microsoft-windows-whea-logger", 17): {
        "fallback_title": "WHEA corrected hardware error (PCIe/bus)",
        "category": "Hardware & Storage",
        "impact_boost": 32,
        "summary": "Windows Hardware Error Architecture logged a corrected PCI Express or bus error.",
        "what_to_check": [
            "Check GPU, NVMe, or PCIe card seating and motherboard BIOS version.",
            "Monitor CPU/chipset temperatures and disable aggressive PCIe ASPM if unstable.",
        ],
    },
    ("microsoft-windows-whea-logger", 18): {
        "fallback_title": "WHEA fatal CPU/hardware error",
        "category": "Hardware & Storage",
        "impact_boost": 40,
        "summary": "A fatal machine-check hardware error occurred (commonly CPU cache, voltage, or overclock instability).",
        "what_to_check": [
            "Reset any CPU/RAM overclock, PBO curve optimizer, or XMP/DOCP profiles to test stability.",
            "Check CPU temperatures, motherboard BIOS updates, and PSU voltage rails.",
        ],
    },
    ("microsoft-windows-whea-logger", 19): {
        "fallback_title": "WHEA corrected CPU/memory hardware error",
        "category": "Hardware & Storage",
        "impact_boost": 34,
        "summary": "The CPU or memory subsystem reported a corrected hardware error.",
        "what_to_check": [
            "Run a memory stability test (MemTest86 / Windows Memory Diagnostic) when convenient.",
            "Verify CPU/RAM clock and voltage settings in BIOS.",
        ],
    },
    ("microsoft-windows-whea-logger", 20): {
        "fallback_title": "WHEA fatal hardware error reported",
        "category": "Hardware & Storage",
        "impact_boost": 40,
        "summary": "A critical hardware fault was logged after a crash or system reset.",
        "what_to_check": [
            "Inspect EventData details for APIC/PCIe component IDs.",
            "Check thermal throttling, PSU health, and BIOS/chipset firmware.",
        ],
    },
    ("microsoft-windows-defrag", 264): {
        "title_template": "Storage optimizer failed on {target}",
        "fallback_title": "Storage optimizer (Defrag/TRIM) failed",
        "category": "Hardware & Storage",
        "impact_boost": -2,
        "summary": "Scheduled TRIM/re-optimization failed, often because the drive/virtual volume does not support the operation.",
        "what_to_check": [
            "Check which drive letter is listed (e.g. virtual disk, RAM disk, or USB enclosure that lacks TRIM pass-through).",
            "If it is an internal SSD, check drive health and controller mode.",
        ],
    },
    # --- System Stability & Crashes ---
    ("microsoft-windows-kernel-power", 41): {
        "fallback_title": "Unexpected system shutdown or power loss",
        "category": "System Stability & Crashes",
        "impact_boost": 36,
        "summary": "Windows rebooted without a clean shutdown (BSOD, hard reset, freeze, or power loss).",
        "what_to_check": [
            "Check BugcheckCode in event details (0 indicates sudden power loss or hard reset; non-zero indicates a BSOD).",
            "Look for BugCheck / WHEA / Display errors right before this timestamp.",
            "Verify PSU cabling, wall power stability, and system thermals.",
        ],
    },
    ("eventlog", 6008): {
        "fallback_title": "Previous system shutdown was unexpected",
        "category": "System Stability & Crashes",
        "impact_boost": 28,
        "summary": "Recorded on startup when the prior Windows session ended abruptly without shutting down cleanly.",
        "what_to_check": [
            "Cross-reference the timestamp mentioned in the message with Kernel-Power 41 or BugCheck events.",
            "Check whether a power outage or forced power-button shutdown happened at that time.",
        ],
    },
    ("microsoft-windows-wer-systemerrorreporting", 1001): {
        "fallback_title": "Windows Error Reporting crash dump recorded",
        "category": "System Stability & Crashes",
        "impact_boost": 30,
        "summary": "A Blue Screen (BSOD) or critical kernel crash dump was saved and reported.",
        "what_to_check": [
            "Note the stop code and dump path (e.g., C:\\Windows\\Minidump) in the event message.",
            "Inspect the minidump with WinDbg or BlueScreenView to pinpoint the faulting driver.",
        ],
    },
    ("bugcheck", 1001): {
        "fallback_title": "System rebooted from a Blue Screen (BugCheck)",
        "category": "System Stability & Crashes",
        "impact_boost": 38,
        "summary": "Windows crashed with a kernel stop code and created a memory dump.",
        "what_to_check": [
            "Read the hex bugcheck code and parameters in the message.",
            "Analyze the referenced dump file to identify the driver responsible.",
        ],
    },
    # --- Drivers & Kernel ---
    ("display", 4101): {
        "fallback_title": "Graphics driver stopped responding and recovered (TDR)",
        "category": "Drivers & Kernel",
        "impact_boost": 24,
        "summary": "The GPU driver timed out (Timeout Detection and Recovery) and Windows reset it.",
        "what_to_check": [
            "Check GPU temperatures and power connectors under 3D load.",
            "Update or cleanly reinstall GPU drivers (or revert if it started after a recent driver update).",
            "Disable GPU overclocking/undervolting if testing stability.",
        ],
    },
    ("nvlddmkm", 13): {
        "fallback_title": "NVIDIA GPU driver graphics exception",
        "category": "Drivers & Kernel",
        "impact_boost": 26,
        "summary": "The NVIDIA kernel driver encountered a hardware or shader execution exception.",
        "what_to_check": [
            "Correlate with Display 4101 or game/app crashes.",
            "Test stock GPU clocks and check PCIe power delivery.",
        ],
    },
    ("nvlddmkm", 14): {
        "fallback_title": "NVIDIA GPU command timeout / reset",
        "category": "Drivers & Kernel",
        "impact_boost": 26,
        "summary": "The NVIDIA driver reset the GPU after a command queue stall.",
        "what_to_check": [
            "Update NVIDIA drivers or perform a clean driver install.",
            "Monitor GPU VRAM/core temperatures.",
        ],
    },
    ("nvlddmkm", 153): {
        "fallback_title": "NVIDIA GPU bus or driver timeout",
        "category": "Drivers & Kernel",
        "impact_boost": 26,
        "summary": "The NVIDIA kernel driver logged a timeout waiting on GPU response.",
        "what_to_check": [
            "Check PCIe slot seating, riser cables (if any), and PSU rail stability.",
            "Update motherboard BIOS and NVIDIA driver.",
        ],
    },
    ("amdkmdag", None): {
        "fallback_title": "AMD GPU driver error",
        "category": "Drivers & Kernel",
        "impact_boost": 24,
        "summary": "The AMD Radeon kernel display driver logged a fault or recovery event.",
        "what_to_check": [
            "Check AMD Adrenalin driver version and GPU temperatures.",
            "Test with stock tuning profile if undervolting/overclocking is active.",
        ],
    },
    ("microsoft-windows-driverframeworks-usermode", 10110): {
        "fallback_title": "User-mode device driver crashed",
        "category": "Drivers & Kernel",
        "impact_boost": 20,
        "summary": "A user-mode driver (e.g., USB peripheral, audio, or sensor) crashed.",
        "what_to_check": [
            "Identify the device name or HID/USB ID in the event details.",
            "Reinstall or update the peripheral's driver if the device stops responding.",
        ],
    },
    ("microsoft-windows-driverframeworks-usermode", 10111): {
        "fallback_title": "Device taken offline after repeated driver crashes",
        "category": "Drivers & Kernel",
        "impact_boost": 22,
        "summary": "Windows restarted or disabled a device because its user-mode driver crashed repeatedly.",
        "what_to_check": [
            "Check Device Manager for devices showing an error code (yellow triangle).",
            "Update firmware or driver for the affected USB/peripheral device.",
        ],
    },
    # --- Services & Startup ---
    ("service control manager", 7000): {
        "title_template": "Service failed to start: {target}",
        "fallback_title": "Windows service failed to start",
        "category": "Services & Startup",
        "impact_boost": 14,
        "summary": "A background service failed to start on demand or at boot.",
        "what_to_check": [
            "Verify whether the named service belongs to uninstalled software or an optional updater.",
            "Check Services (services.msc) startup type and binary path for missing executables.",
        ],
    },
    ("service control manager", 7001): {
        "title_template": "Service dependency failure: {target}",
        "fallback_title": "Service failed due to missing dependency",
        "category": "Services & Startup",
        "impact_boost": 16,
        "summary": "A service could not start because another service it depends on failed to start.",
        "what_to_check": [
            "Look for an earlier Service Control Manager error explaining why the dependency failed.",
            "Check the Dependencies tab for the service in services.msc.",
        ],
    },
    ("service control manager", 7009): {
        "title_template": "Service startup timed out: {target}",
        "fallback_title": "Service connection timed out",
        "category": "Services & Startup",
        "impact_boost": 12,
        "summary": "Windows waited 30 seconds for the service to respond during startup, then aborted.",
        "what_to_check": [
            "Usually paired with Event 7000 for the same service.",
            "Check whether the service is blocked, slow to initialize, or leftover from an app.",
        ],
    },
    ("service control manager", 7022): {
        "title_template": "Service hung on starting: {target}",
        "fallback_title": "Service hung during startup",
        "category": "Services & Startup",
        "impact_boost": 16,
        "summary": "The service stalled in a 'Starting' state.",
        "what_to_check": [
            "Check application logs for the corresponding service around the same timestamp.",
        ],
    },
    ("service control manager", 7023): {
        "title_template": "Service terminated with error: {target}",
        "fallback_title": "Service terminated with an error",
        "category": "Services & Startup",
        "impact_boost": 18,
        "summary": "A service stopped unexpectedly and returned a Windows error code.",
        "what_to_check": [
            "Look up the error code in the message (access denied, file not found, etc.).",
            "Check the application's own log folder or Event Viewer Application log.",
        ],
    },
    ("service control manager", 7024): {
        "title_template": "Service exited with service-specific error: {target}",
        "fallback_title": "Service terminated with specific error",
        "category": "Services & Startup",
        "impact_boost": 18,
        "summary": "A service exited unexpectedly with an application-defined error code.",
        "what_to_check": [
            "Inspect the numeric error code and check the service's own logs.",
        ],
    },
    ("service control manager", 7031): {
        "title_template": "Service crashed unexpectedly: {target}",
        "fallback_title": "Service terminated unexpectedly",
        "category": "Services & Startup",
        "impact_boost": 20,
        "summary": "A service crashed and triggered Windows recovery action.",
        "what_to_check": [
            "Check Application Error 1000 events at the same timestamp for the crashing process.",
            "Update or repair the software that owns this service.",
        ],
    },
    ("service control manager", 7034): {
        "title_template": "Service crashed without recovery: {target}",
        "fallback_title": "Service terminated unexpectedly",
        "category": "Services & Startup",
        "impact_boost": 20,
        "summary": "A service terminated unexpectedly and did not have automatic recovery configured.",
        "what_to_check": [
            "Check Application log for crash details at the exact timestamp.",
            "Verify software updates or configuration files for that service.",
        ],
    },
    # --- Applications ---
    ("application error", 1000): {
        "title_template": "Application crashed: {target}",
        "fallback_title": "Application crash recorded",
        "category": "Applications",
        "impact_boost": 18,
        "summary": "A user-mode program crashed due to an unhandled exception in the app or a loaded DLL.",
        "what_to_check": [
            "Check the faulting module (e.g., ntdll.dll or a plugin DLL) and exception code in the message.",
            "Update or repair the crashing application if it affects your daily workflow.",
        ],
    },
    ("application hang", 1002): {
        "title_template": "Application froze (hang): {target}",
        "fallback_title": "Application stopped responding",
        "category": "Applications",
        "impact_boost": 14,
        "summary": "A program stopped responding to Windows UI messages and had to be closed or recovered.",
        "what_to_check": [
            "Check if hangs coincide with high disk latency or GPU driver resets.",
            "Update the affected app or disable problematic extensions/overlays.",
        ],
    },
    (".net runtime", 1026): {
        "title_template": ".NET unhandled exception: {target}",
        "fallback_title": ".NET application unhandled exception",
        "category": "Applications",
        "impact_boost": 18,
        "summary": "A .NET application crashed due to an unhandled runtime exception.",
        "what_to_check": [
            "Read the exception type and stack trace inside the message body.",
            "Check if a .NET runtime update or app update is available.",
        ],
    },
    ("msiinstaller", 10005): {
        "fallback_title": "MSI installer error during setup/update",
        "category": "Applications",
        "impact_boost": 10,
        "summary": "A Windows Installer package failed during installation, repair, or removal.",
        "what_to_check": [
            "Check which product name and MSI error code appear in the message.",
        ],
    },
    ("msiinstaller", 11708): {
        "fallback_title": "Software installation did not complete",
        "category": "Applications",
        "impact_boost": 10,
        "summary": "A Windows Installer operation exited unsuccessfully.",
        "what_to_check": [
            "Verify whether you canceled an installer or if an app failed to update cleanly.",
        ],
    },
    # --- Security & Firmware ---
    ("microsoft-windows-tpm-wmi", 1796): {
        "fallback_title": "Secure Boot DB/DBX update error",
        "category": "Security & Firmware",
        "impact_boost": 22,
        "summary": "Windows could not apply a Secure Boot signature database update to firmware.",
        "what_to_check": [
            "Check if a motherboard BIOS update is available from your vendor.",
            "Verify Secure Boot state in msinfo32 (System Information).",
        ],
    },
    ("microsoft-windows-tpm-wmi", 1801): {
        "fallback_title": "Secure Boot certificates need updating",
        "category": "Security & Firmware",
        "impact_boost": 15,
        "summary": "Windows reports that Secure Boot CA/keys on this motherboard are pending update (2023/2026 certificate rollout).",
        "what_to_check": [
            "Check motherboard BIOS updates (ASUS/OEM firmware updates often deliver updated Secure Boot keys).",
            "Review Windows Update optional/firmware updates when ready to address it.",
        ],
    },
    ("schannel", 36871): {
        "fallback_title": "TLS/SSL credential creation failed",
        "category": "Security & Firmware",
        "impact_boost": 14,
        "summary": "Schannel failed to initialize TLS client/server credentials.",
        "what_to_check": [
            "Check if a local dev server, VPN, or service is referencing an expired or missing certificate.",
        ],
    },
    ("schannel", 36874): {
        "fallback_title": "TLS connection rejected (unsupported cipher/protocol)",
        "category": "Security & Firmware",
        "impact_boost": 8,
        "summary": "A remote endpoint or local app attempted an incompatible TLS protocol or cipher suite.",
        "what_to_check": [
            "Usually benign unless a specific app fails to connect over HTTPS.",
        ],
    },
    ("schannel", 36887): {
        "fallback_title": "Remote TLS fatal alert received",
        "category": "Security & Firmware",
        "impact_boost": 6,
        "summary": "A remote server sent a TLS alert closing a secure connection.",
        "what_to_check": [
            "Note the alert code in the message; only actionable if a specific app loses connectivity.",
        ],
    },
    ("schannel", 36888): {
        "fallback_title": "Local TLS fatal alert generated",
        "category": "Security & Firmware",
        "impact_boost": 6,
        "summary": "Windows Schannel generated a fatal TLS alert while negotiating a connection.",
        "what_to_check": [
            "Check if an older app or self-signed local certificate failed TLS handshake.",
        ],
    },
    ("microsoft-windows-kerberos-key-distribution-center", None): {
        "fallback_title": "Kerberos KDC authentication issue",
        "category": "Security & Firmware",
        "impact_boost": 16,
        "summary": "Kerberos authentication encountered a ticket or key distribution error.",
        "what_to_check": [
            "Verify system clock accuracy and domain/network connectivity if on a work network.",
        ],
    },
    ("kerberos", None): {
        "fallback_title": "Kerberos authentication warning/error",
        "category": "Security & Firmware",
        "impact_boost": 14,
        "summary": "Windows Kerberos client reported an authentication or SPN issue.",
        "what_to_check": [
            "Check whether this relates to a work/SMB network share or stale credentials.",
        ],
    },
    # --- Updates & Backup ---
    ("microsoft-windows-windowsupdateclient", 20): {
        "title_template": "Windows Update failed to install: {target}",
        "fallback_title": "Windows Update installation failed",
        "category": "Updates & Backup",
        "impact_boost": 16,
        "summary": "Windows Update or Microsoft Store failed to install a package or OS update.",
        "what_to_check": [
            "Error 0x80073D02 typically means the app/package was running during update and just needs to close to finish.",
            "Open Settings -> Windows Update or Microsoft Store Downloads to see if a retry is pending.",
        ],
    },
    ("microsoft-windows-windowsupdateclient", 25): {
        "title_template": "Windows Update download/metadata error: {target}",
        "fallback_title": "Windows Update check/download failed",
        "category": "Updates & Backup",
        "impact_boost": 14,
        "summary": "Windows Update encountered an error while checking or downloading updates.",
        "what_to_check": [
            "Verify internet connectivity and retry Windows Update later.",
        ],
    },
    ("vss", 13): {
        "fallback_title": "Volume Shadow Copy (VSS) COM registration error",
        "category": "Updates & Backup",
        "impact_boost": 10,
        "summary": "The Volume Shadow Copy Service encountered an unexpected error querying a VSS writer/COM component.",
        "what_to_check": [
            "Check if backup or System Restore is failing; if error is 0x8007045b, it simply happened during shutdown.",
        ],
    },
    ("vss", 8193): {
        "fallback_title": "Volume Shadow Copy (VSS) unexpected failure",
        "category": "Updates & Backup",
        "impact_boost": 12,
        "summary": "Volume Shadow Copy failed an internal routine (often during backup, restore point creation, or shutdown).",
        "what_to_check": [
            "Inspect the HR code: 0x8007045b means Windows was shutting down and is harmless.",
            "Otherwise check System Restore / backup software health and 'vssadmin list writers'.",
        ],
    },
    ("vss", 8194): {
        "fallback_title": "Volume Shadow Copy (VSS) permission error",
        "category": "Updates & Backup",
        "impact_boost": 14,
        "summary": "VSS could not access a writer or COM security setting.",
        "what_to_check": [
            "Verify whether restore points or backup jobs are failing.",
        ],
    },
    ("system restore", 8193): {
        "fallback_title": "System Restore failed to create restore point",
        "category": "Updates & Backup",
        "impact_boost": 12,
        "summary": "System Restore could not create a snapshot (frequently triggered when a restore point runs right as Windows shuts down).",
        "what_to_check": [
            "Check System Protection settings and confirm recent restore points still exist if you rely on them.",
        ],
    },
    ("servicing", None): {
        "fallback_title": "Windows Servicing / component store error",
        "category": "Updates & Backup",
        "impact_boost": 18,
        "summary": "Windows Component-Based Servicing reported an update or package staging failure.",
        "what_to_check": [
            "Inspect C:\\Windows\\Logs\\CBS\\CBS.log if Windows Updates are failing.",
        ],
    },
    ("cbs", None): {
        "fallback_title": "Windows Component-Based Servicing (CBS) error",
        "category": "Updates & Backup",
        "impact_boost": 18,
        "summary": "Windows package servicing encountered an error.",
        "what_to_check": [
            "Check DISM /ScanHealth (read-only) if Windows Update or optional features fail.",
        ],
    },
    ("microsoft-windows-servicing", None): {
        "fallback_title": "Windows Servicing stack error",
        "category": "Updates & Backup",
        "impact_boost": 18,
        "summary": "Windows Servicing reported a package installation or rollback issue.",
        "what_to_check": [
            "Check Windows Update history for failed KBs.",
        ],
    },
    # --- Network & Virtualization ---
    ("microsoft-windows-hyper-v-vmswitch", 32): {
        "fallback_title": "Hyper-V virtual switch failed to bind adapter",
        "category": "Network & Virtualization",
        "impact_boost": 8,
        "summary": "A virtual network adapter could not connect to a Hyper-V virtual switch port (often caused by WSL2, Docker, or VM sandbox teardown).",
        "what_to_check": [
            "If you use WSL2, Docker, or Hyper-V VMs and networking works fine, this is typically benign teardown churn.",
            "Only investigate if VMs or WSL2 lose network connectivity.",
        ],
    },
    ("microsoft-windows-distributedcom", 10010): {
        "fallback_title": "DCOM server did not register within timeout",
        "category": "Network & Virtualization",
        "impact_boost": -8,
        "summary": "A COM/DCOM background component did not respond before Windows' timeout (very common after sleep, fast startup, or app exit).",
        "what_to_check": [
            "Usually low-impact background chatter unless the specific CLSID/AppID corresponds to an app that fails to launch.",
        ],
    },
    ("microsoft-windows-restartmanager", 10006): {
        "title_template": "App could not be shut down by Restart Manager: {target}",
        "fallback_title": "Restart Manager could not shut down an application",
        "category": "Network & Virtualization",
        "impact_boost": -6,
        "summary": "An installer/updater asked a running program or helper service to close and it declined or timed out.",
        "what_to_check": [
            "Close the named app manually if an update is waiting to finish.",
        ],
    },
}


def get_issue_rule(provider: str, event_id: int) -> Optional[Dict[str, Any]]:
    """Look up curated rule for (provider, event_id) or provider wildcard."""
    prov = (provider or "").strip().lower()
    return ISSUE_RULES.get((prov, int(event_id))) or ISSUE_RULES.get((prov, None))


def infer_category(provider: str, log_name: str, message: str = "") -> str:
    """Fallback heuristic category classifier for events without a curated rule."""
    prov = (provider or "").lower()
    log = (log_name or "").lower()
    msg = (message or "").lower()

    if any(k in prov for k in ("disk", "ntfs", "storahci", "stornvme", "whea", "defrag", "partmgr", "volmgr", "volsnap")):
        return "Hardware & Storage"
    if any(k in prov for k in ("kernel-power", "bugcheck", "wer-systemerrorreporting", "eventlog")):
        return "System Stability & Crashes"
    if any(k in prov for k in ("display", "nvlddmkm", "amdkmdag", "igfx", "driverframeworks", "kernel-pnp", "pci")):
        return "Drivers & Kernel"
    if "service control manager" in prov:
        return "Services & Startup"
    if any(k in prov for k in ("tpm", "schannel", "kerberos", "lsa", "bitlocker", "security", "certificate", "audit")):
        return "Security & Firmware"
    if any(k in prov for k in ("windowsupdate", "vss", "system restore", "servicing", "cbs", "wuauserv", "backup")):
        return "Updates & Backup"
    if any(k in prov for k in ("hyper-v", "vmswitch", "wlan", "dns", "tcpip", "dhcp", "netbt", "ndis", "distributedcom", "w32time", "time-service")):
        return "Network & Virtualization"
    if any(k in prov for k in ("application error", "application hang", ".net", "msiinstaller", "restartmanager")):
        return "Applications"

    if log == "application":
        if any(k in msg for k in ("shadow copy", "instantáneas", "vss")):
            return "Updates & Backup"
        return "Applications"
    if log == "setup":
        return "Updates & Backup"
    if log == "security":
        return "Security & Firmware"
    return "Other"


def format_issue_title(
    rule: Optional[Dict[str, Any]],
    provider: str,
    event_id: int,
    target: Optional[str],
) -> str:
    """Build a human-readable issue title from a curated rule or fallback pattern."""
    if rule:
        if target and rule.get("title_template"):
            return rule["title_template"].format(target=target)
        return rule.get("fallback_title") or f"{provider} (Event {event_id})"

    if target:
        return f"{provider} ({event_id}): {target}"
    return f"{provider} — Event {event_id}"
