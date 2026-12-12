import copy
import io
import json
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

import agent_tools
import collect_events
import rules

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_REPORT_PATH = REPO_ROOT / "examples" / "sample_report.json"


def _make_synthetic_logs():
    now = datetime.now(timezone.utc)
    t1 = (now - timedelta(minutes=20)).isoformat().replace("+00:00", "Z")
    t2 = (now - timedelta(minutes=18)).isoformat().replace("+00:00", "Z")
    t3 = (now - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    return [
        {
            "log_name": "System",
            "status": "ok",
            "error_message": None,
            "events": [
                {
                    "provider": "Microsoft-Windows-Kernel-Power",
                    "event_id": 41,
                    "level": 1,
                    "time_utc": t1,
                    "properties": ["0"],
                    "message": "The system has rebooted without cleanly shutting down first.",
                },
                {
                    "provider": "Service Control Manager",
                    "event_id": 7031,
                    "level": 2,
                    "time_utc": t2,
                    "properties": ["Print Spooler", "1", "60000"],
                    "message": "The Print Spooler service terminated unexpectedly.",
                },
                {
                    "provider": "Microsoft-Windows-DistributedCOM",
                    "event_id": 10016,
                    "level": 3,
                    "time_utc": t3,
                    "properties": ["application-specific", "Local"],
                    "message": "The application-specific permission settings do not grant Local Activation permission.",
                },
            ],
        },
        {
            "log_name": "Application",
            "status": "ok",
            "error_message": None,
            "events": [
                {
                    "provider": "Application Error",
                    "event_id": 1000,
                    "level": 2,
                    "time_utc": t2,
                    "properties": ["worker.exe", "1.0.0.0", "abc", "ucrtbase.dll"],
                    "message": "Faulting application name: worker.exe, faulting module: ucrtbase.dll",
                },
                {
                    "provider": "Application Error",
                    "event_id": 1000,
                    "level": 2,
                    "time_utc": t3,
                    "properties": ["worker.exe", "1.0.0.0", "abc", "ucrtbase.dll"],
                    "message": "Faulting application name: worker.exe, faulting module: ucrtbase.dll",
                },
            ],
        },
    ]


class TestRulesAndAnalysis(unittest.TestCase):
    def test_extract_target_identifies_exe_and_service(self):
        exe_target = rules.extract_target(
            "Application Error",
            1000,
            ["worker.exe", "1.0.0.0"],
            "Faulting application name: worker.exe",
        )
        self.assertEqual(exe_target, "worker.exe")

        svc_target = rules.extract_target(
            "Service Control Manager",
            7031,
            ["Print Spooler", "1"],
            "The Print Spooler service terminated unexpectedly.",
        )
        self.assertEqual(svc_target, "Print Spooler")

    def test_noise_suppression_separates_benign_from_actionable(self):
        is_noise, reason = rules.evaluate_noise(
            "Microsoft-Windows-DistributedCOM", 10016, 3, count=5, count_24h=2
        )
        self.assertTrue(is_noise)
        self.assertTrue(bool(reason))

        kp_noise, _ = rules.evaluate_noise(
            "Microsoft-Windows-Kernel-Power", 41, 1, count=1, count_24h=1
        )
        self.assertFalse(kp_noise)

    def test_build_report_groups_duplicates_and_scores_health(self):
        report = collect_events.build_report(_make_synthetic_logs(), days=30, max_per_log=1000)
        self.assertIn("meta", report)
        self.assertIn("stats", report)
        self.assertGreaterEqual(report["stats"]["health_score"], 0)
        self.assertLessEqual(report["stats"]["health_score"], 100)

        # Two Application Error 1000 events for worker.exe should collapse into 1 grouped issue
        app_issues = [
            i for i in report["issues"]
            if i["provider"] == "Application Error" and i["event_id"] == 1000
        ]
        self.assertEqual(len(app_issues), 1)
        self.assertEqual(app_issues[0]["count"], 2)

        # DCOM 10016 should be placed in noise_issues
        noise_ids = {(i["provider"], i["event_id"]) for i in report["noise_issues"]}
        self.assertIn(("Microsoft-Windows-DistributedCOM", 10016), noise_ids)


class TestAgentToolsAndCLI(unittest.TestCase):
    def setUp(self):
        self.report = collect_events.build_report(_make_synthetic_logs(), days=30, max_per_log=1000)

    def test_filter_and_compact_report(self):
        filtered_issues, filtered_noise = agent_tools.filter_report_issues(
            self.report,
            min_severity="high",
            top=2,
        )
        compact = agent_tools.build_compact_report(
            self.report,
            filtered_issues,
            filtered_noise,
            filters_applied={"min_severity": "high", "top": 2},
        )
        self.assertLessEqual(len(compact["issues"]), 2)
        for item in compact["issues"]:
            self.assertIn(item["severity"], ("critical", "high"))
            self.assertNotIn("daily_counts", item)

        md = agent_tools.format_markdown(compact)
        self.assertTrue(len(md.strip()) > 0)

    def test_causal_timeline_from_report(self):
        anchor_iso = self.report["issues"][0]["last_seen"]
        anchor_utc = agent_tools.parse_cli_datetime(anchor_iso)
        timeline = agent_tools.build_causal_timeline_from_report(
            self.report,
            target_utc=anchor_utc,
            window_minutes=10.0,
            include_noise=False,
        )
        self.assertEqual(timeline["mode"], "around")
        self.assertGreaterEqual(len(timeline["events"]), 1)

    def test_snapshot_diff_detects_new_and_resolved(self):
        baseline = copy.deepcopy(self.report)
        current = copy.deepcopy(self.report)
        # Drop the first issue in baseline so it looks "new" in current
        removed = baseline["issues"].pop(0)
        diff = agent_tools.build_report_diff(baseline, current)
        self.assertEqual(diff["mode"], "diff")
        new_keys = {(i["provider"], i["event_id"]) for i in diff["new_issues"]}
        self.assertIn((removed["provider"], removed["event_id"]), new_keys)

    def test_redact_payload_masks_host_paths_and_sids(self):
        payload = {
            "meta": {"computer_name": "SECRET-PC"},
            "issues": [
                {
                    "title": "Crash on SECRET-PC",
                    "sample_message": r"Failed for C:\Users\Alice\app.exe SID S-1-5-21-1234567890-1234567890-1234567890-1001",
                }
            ],
        }
        redacted = agent_tools.redact_payload(payload, computer_name="SECRET-PC")
        serialized = json.dumps(redacted)
        self.assertNotIn("SECRET-PC", serialized)
        self.assertNotIn("Alice", serialized)
        self.assertNotIn("S-1-5-21-1234567890", serialized)

    def test_cli_offline_sample_report_and_fail_on_gate(self):
        self.assertTrue(SAMPLE_REPORT_PATH.exists(), "examples/sample_report.json must exist")

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = collect_events.main([
                "--from-report", str(SAMPLE_REPORT_PATH),
                "--stdout",
                "--format", "compact-json",
            ])
        self.assertEqual(code, 0)
        parsed = json.loads(buf.getvalue())
        self.assertGreaterEqual(len(parsed["issues"]), 1)

        # Sample report includes a Critical Kernel-Power 41 event -> --fail-on critical returns exit code 2
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            gate_code = collect_events.main([
                "--from-report", str(SAMPLE_REPORT_PATH),
                "--stdout",
                "--fail-on", "critical",
            ])
        self.assertEqual(gate_code, 2)


if __name__ == "__main__":
    unittest.main()
