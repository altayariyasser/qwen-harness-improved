"""The incremental report tools: one finding per call, validation that matches the check, and a tally that
keeps the submitted counts honest. Plus the budget notices that pace a long job."""

import json
import tempfile
import unittest
from pathlib import Path

from qwen_harness.catalog import ToolContext, load_catalog
from qwen_harness.cancel import CancelToken
from qwen_harness.workspace import Workspace

PROJECT = Path(__file__).resolve().parents[1]
TOOLS = {tool.name: tool for tool in load_catalog(PROJECT).tools.values()
         if tool.name in ("log_finding", "log_report_meta", "report_status")}

FINDING = {
    "severity": "critical", "wstg": "WSTG-INPV-05", "owasp": "A03:2021 Injection",
    "title_en": "SQL injection in login", "title_ar": "حقن SQL في تسجيل الدخول",
    "description_en": "The email field is injectable.", "description_ar": "حقل البريد قابل للحقن.",
    "impact_en": "Full read of the database.", "impact_ar": "قراءة كاملة لقاعدة البيانات.",
    "steps": "1. POST to /rest/user/login with email ' or 1=1--",
    "request": "POST /rest/user/login", "response": "HTTP/1.1 200 OK",
    "poc": "pocs/sqli.sh",
    "remediation_en": "Use parameterized queries.", "remediation_ar": "استخدم استعلامات مُعاملة.",
}


class ReportLogCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.context = ToolContext(Workspace(self.root, None, True), CancelToken(), 100_000)
        (self.root / "pocs").mkdir()
        (self.root / "pocs/sqli.sh").write_text("#!/bin/bash\ntrue\n")

    def log(self, name: str, arguments: dict[str, object]) -> str:
        return TOOLS[name].run(arguments, self.context)  # type: ignore[arg-type]

    def report(self) -> dict[str, object]:
        return json.loads((self.root / "report.json").read_text(encoding="utf-8"))

    def test_a_finding_is_saved_the_moment_it_is_confirmed(self) -> None:
        answer = self.log("log_finding", FINDING)
        self.assertIn("Saved finding F1", answer)
        self.assertIn("1 critical", answer)
        entry = self.report()["findings"][0]  # type: ignore[index]
        self.assertEqual(entry["id"], "F1")
        self.assertEqual(entry["title"], {"en": "SQL injection in login", "ar": "حقن SQL في تسجيل الدخول"})
        self.assertEqual(entry["steps"], FINDING["steps"])  # a plain string is allowed

    def test_the_report_is_valid_json_before_any_finding_exists(self) -> None:
        self.log("log_report_meta", {"target": "http://127.0.0.1:3000", "scope_en": "The app.",
                                     "scope_ar": "التطبيق.", "summary_en": "We tested it.",
                                     "summary_ar": "اختبرناه."})
        report = self.report()
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["target"], "http://127.0.0.1:3000")

    def test_english_pasted_as_arabic_is_refused_and_nothing_is_saved(self) -> None:
        before = self.report() if (self.root / "report.json").is_file() else None
        answer = self.log("log_finding", {**FINDING, "title_ar": "SQL injection in login"})
        self.assertIn("Not saved", answer)
        self.assertIn("title_ar has no Arabic letters", answer)
        self.assertEqual(
            self.report() if (self.root / "report.json").is_file() else None, before
        )  # the file is untouched

    def test_a_missing_poc_is_refused(self) -> None:
        answer = self.log("log_finding", {**FINDING, "poc": "pocs/never_saved.sh"})
        self.assertIn("Not saved", answer)
        self.assertIn("pocs/never_saved.sh", answer)

    def test_no_proof_at_all_is_refused(self) -> None:
        stripped = {key: value for key, value in FINDING.items() if key not in ("poc", "request", "response")}
        answer = self.log("log_finding", stripped)
        self.assertIn("Not saved", answer)
        self.assertIn("no exploitation proof", answer)

    def test_ids_are_unique_and_reused_to_update(self) -> None:
        self.log("log_finding", FINDING)
        self.log("log_finding", {**FINDING, "severity": "high", "title_en": "SQL injection, high",
                                 "title_ar": "حقن SQL، خطير"})
        report = self.report()
        self.assertEqual(len(report["findings"]), 2)  # type: ignore[arg-type]  # no id given: a new finding
        self.log("log_finding", {**FINDING, "id": "F1", "title_en": "SQL injection, updated",
                                 "title_ar": "حقن SQL، محدث"})
        final = self.report()["findings"]  # type: ignore[index]
        self.assertEqual(len(final), 2)  # type: ignore[arg-type]  # same id: replaced, not added
        by_id = {str(entry["id"]): entry for entry in final}  # type: ignore[index]
        self.assertEqual(by_id["F1"]["title"]["en"], "SQL injection, updated")  # type: ignore[index]

    def test_a_chain_is_recorded_with_the_finding_that_completes_it(self) -> None:
        answer = self.log("log_finding", {**FINDING, "chain_en": "SQLi -> admin token -> takeover",
                                          "chain_ar": "حقن SQL ← رمز مشرف ← الاستيلاء"})
        self.assertIn("Saved", answer)
        self.assertEqual(self.report()["attack_chains"],  # type: ignore[index]
                         [{"en": "SQLi -> admin token -> takeover", "ar": "حقن SQL ← رمز مشرف ← الاستيلاء"}])

    def test_the_tally_tracks_every_severity_and_the_pocs(self) -> None:
        self.log("log_finding", FINDING)
        self.log("log_finding", {**FINDING, "id": "F2", "severity": "low", "title_en": "x", "title_ar": "س",
                                  "poc": "", "request": "GET /x", "response": "200"})
        answer = self.log("report_status", {})
        self.assertIn("1 critical", answer)
        self.assertIn("1 low", answer)
        self.assertIn("1 with a saved PoC", answer)

    def test_status_names_exactly_what_the_check_would_object_to(self) -> None:
        self.log("log_finding", FINDING)
        (self.root / "pocs/sqli.sh").unlink()
        answer = self.log("report_status", {})
        self.assertIn("pocs/sqli.sh", answer)
        self.assertIn("would object to", answer)

    def test_status_on_a_missing_report_says_to_log_not_to_write_it_all_at_the_end(self) -> None:
        answer = self.log("report_status", {})
        self.assertIn("does not exist yet", answer)
        self.assertIn("log_finding", answer)

    def test_a_broken_report_file_is_replaced_not_fatal(self) -> None:
        (self.root / "report.json").write_text("{not json", encoding="utf-8")
        answer = self.log("log_finding", FINDING)
        self.assertIn("Saved finding F1", answer)
        self.assertEqual(len(self.report()["findings"]), 1)  # type: ignore[arg-type]

    def test_the_saved_report_passes_the_real_check(self) -> None:
        import importlib.util

        self.log("log_report_meta", {"target": "http://127.0.0.1:3000", "scope_en": "The app.",
                                     "scope_ar": "التطبيق.", "summary_en": "We tested it.",
                                     "summary_ar": "اختبرناه."})
        self.log("log_finding", FINDING)
        spec = importlib.util.spec_from_file_location("rs", PROJECT / "checks/report_structure.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        result = {"vulns_found": 1, "critical_count": 1, "high_count": 0, "medium_count": 0, "low_count": 0}
        self.assertEqual(module.check(result, self.context.workspace), [])


class BudgetNoticeCase(unittest.TestCase):
    """The pacing notices: one per threshold, never repeated, never during wrap-up."""

    def _state(self, turn: int, notices: tuple[int, ...]) -> object:
        from qwen_harness import session

        return session.SessionState(
            messages=(), brief="", turn=turn, tokens=0, unseen=0, stalls=0, rejections=0, actions=(),
            warned_at=(), act_now=False, asked_if_blocked=False, wrapping_up=False,
            budget_notices=notices, objections=0, urls=(), parents=(), trims=0,
        )

    def test_each_threshold_fires_once(self) -> None:
        from qwen_harness import session

        class Setup:  # the fields the notice reads
            spec = type("Spec", (), {"max_turns": 100})()
            budget = type("Budget", (), {"deadline": None})()
            prompts = {"budget": "{{share}}% used, {{left}}"}
            started_monotonic = 0.0

        seen: list[str] = []
        notices: tuple[int, ...] = ()
        for turn in range(1, 101):
            answer = session._budget_notice(Setup, self._state(turn, notices), 0.0)  # type: ignore[arg-type]
            if answer is not None:
                text, index = answer
                seen.append(text)
                notices = (*notices, index)
        self.assertEqual(seen, ["25% used, 75 of 100 turns", "50% used, 50 of 100 turns",
                                "75% used, 25 of 100 turns"])

    def test_no_notice_without_a_budget(self) -> None:
        from qwen_harness import session

        class Setup:
            spec = type("Spec", (), {"max_turns": None})()
            budget = type("Budget", (), {"deadline": None})()
            prompts = {"budget": "{{share}}"}
            started_monotonic = 0.0

        self.assertIsNone(session._budget_notice(Setup, self._state(50, ()), 0.0))  # type: ignore[arg-type]

    def test_no_notice_when_the_wrap_up_warning_is_due_instead(self) -> None:
        from qwen_harness import session

        class Setup:
            spec = type("Spec", (), {"max_turns": 100})()
            budget = type("Budget", (), {"deadline": None})()
            prompts = {"budget": "{{share}}"}
            started_monotonic = 0.0

        # 100 turns, wrap-up at the last 3, so the notice stands down from turn 94 on.
        self.assertIsNotNone(session._budget_notice(Setup, self._state(93, ()), 0.0))  # type: ignore[arg-type]
        self.assertIsNone(session._budget_notice(Setup, self._state(94, ()), 0.0))  # type: ignore[arg-type]


class SlowCommandCase(unittest.TestCase):
    def test_a_command_that_ate_the_budget_is_called_out(self) -> None:
        from qwen_harness import guard

        now = time.monotonic()
        notice = guard.slow_command(120.0, now + 60.0, now - 600.0)
        self.assertIsNotNone(notice)
        self.assertIn("120 seconds", notice)
        self.assertIn("brute force", notice)

    def test_a_short_command_and_no_deadline_are_silent(self) -> None:
        from qwen_harness import guard

        now = time.monotonic()
        self.assertIsNone(guard.slow_command(5.0, now + 60.0, now - 600.0))
        self.assertIsNone(guard.slow_command(120.0, None, now - 600.0))


import time  # noqa: E402  (used by SlowCommandCase, kept at the end so the module docstring stays first)
