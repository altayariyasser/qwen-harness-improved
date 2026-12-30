"""Incremental report logging: record each confirmed finding into /work/report.json as it is proven.

Writing the whole bilingual report in one go at the end of a long assessment is what makes a run run out of
turns with nothing to show. These tools split that deliverable into small pieces: one call per finding, made
the moment the finding is confirmed. The file stays valid at every moment — a skeleton exists from the first
finding, so a usable partial report survives an early cutoff — each entry is validated exactly the way the
`report_structure` check will validate it, and every answer carries a running severity tally so the counts
submitted with submit_result always match the report.
"""

import json
import re
from pathlib import Path
from typing import cast

from qwen_harness.catalog import Tool, ToolContext
from qwen_harness.jsontypes import JsonObject

REPORT_FILE = "report.json"
SEVERITIES = ("critical", "high", "medium", "low")
ARABIC = re.compile(r"[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]")


def _report_path(context: ToolContext) -> Path:
    return context.workspace.resolve(REPORT_FILE)


def _load(path: Path) -> JsonObject:
    """Read the report, or a skeleton when it does not exist yet. A broken file is replaced, not fatal:
    the findings already saved are re-added one by one, so nothing confirmed is lost."""
    empty: JsonObject = {"target": "", "scope": {"en": "", "ar": ""}, "summary": {"en": "", "ar": ""},
                         "findings": [], "attack_chains": []}  # fmt: skip
    if not path.is_file():
        return empty
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return empty
    if not isinstance(loaded, dict):
        return empty
    report = cast(JsonObject, loaded)
    if not isinstance(report.get("findings"), list):
        report["findings"] = []
    if not isinstance(report.get("attack_chains"), list):
        report["attack_chains"] = []
    return report


def _save(path: Path, report: JsonObject) -> None:
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _pair(where: str, field: str, english: str, arabic: str, problems: list[str]) -> JsonObject | None:
    """Both languages, or a precise problem. Returns None when the entry must not be saved."""
    if not english.strip():
        problems.append(f"{where}: {field}_en is empty — write the English text")
        return None
    if not arabic.strip():
        problems.append(f"{where}: {field}_ar is empty — write the Arabic {field} as well")
        return None
    if not ARABIC.search(arabic):
        problems.append(
            f"{where}: {field}_ar has no Arabic letters — it looks like English was pasted in; write it in Arabic"
        )
        return None
    return {"en": english.strip(), "ar": arabic.strip()}


def _exists(context: ToolContext, reference: str) -> bool:
    try:
        return context.workspace.resolve(reference).is_file()
    except ValueError:
        return False


def _proof(where: str, finding: JsonObject, context: ToolContext, problems: list[str]) -> None:
    """A finding is only a finding when the proof is there: a saved PoC, or the raw request and response."""
    poc = str(finding.get("poc", "")).strip()
    request = str(finding.get("request", "")).strip()
    response = str(finding.get("response", "")).strip()
    if poc and not _exists(context, poc):
        problems.append(f"{where}: poc '{poc}' was not found under /work — save the PoC first, then log the finding")
    if not poc and not (request and response):
        problems.append(
            f"{where}: no exploitation proof — give a 'poc' path, or both 'request' and 'response'"
        )
    for index, shot in enumerate(cast(list[str], finding.get("screenshots", []))):
        if not _exists(context, str(shot)):
            problems.append(f"{where}: screenshots[{index}] '{shot}' was not found under /work")


def _validate_finding(where: str, finding: JsonObject, context: ToolContext, seen: set[str]) -> list[str]:
    problems: list[str] = []
    fid = str(finding.get("id", "")).strip()
    if not fid:
        problems.append(f"{where}: 'id' is empty — give it a short id like F1")
    elif fid in seen:
        problems.append(f"{where}: id '{fid}' is used by another finding — ids must be unique")
    seen.add(fid)
    if str(finding.get("severity", "")).strip().lower() not in SEVERITIES:
        problems.append(f"{where}: 'severity' must be one of {', '.join(SEVERITIES)}")
    if not str(finding.get("wstg", "")).strip():
        problems.append(f"{where}: 'wstg' is empty — cite the OWASP WSTG id, e.g. WSTG-ATHZ-04")
    for field in ("title", "description", "impact", "remediation"):
        value = finding.get(field)
        if not isinstance(value, dict):
            problems.append(f"{where}: '{field}' must be an object with 'en' and 'ar' text")
            continue
        _pair(where, field, str(value.get("en", "")), str(value.get("ar", "")), problems)
    steps = finding.get("steps")
    if isinstance(steps, dict):
        _pair(where, "steps", str(steps.get("en", "")), str(steps.get("ar", "")), problems)
    elif not str(steps or "").strip():
        problems.append(f"{where}: 'steps' is empty — write how to reproduce it, numbered")
    _proof(where, finding, context, problems)
    return problems


def _tally(report: JsonObject) -> str:
    findings = cast(list[JsonObject], report["findings"])
    counts = {severity: 0 for severity in SEVERITIES}
    with_poc = 0
    for finding in findings:
        severity = str(finding.get("severity", "")).strip().lower()
        if severity in counts:
            counts[severity] += 1
        if str(finding.get("poc", "")).strip():
            with_poc += 1
    parts = ", ".join(f"{counts[severity]} {severity}" for severity in SEVERITIES if counts[severity])
    listed = f"{len(findings)} finding(s): {parts or 'none'}"
    return f"{listed}; {with_poc} with a saved PoC. Submit exactly these numbers as vulns_found and the *_count values."


def _next_id(report: JsonObject) -> str:
    numbers = [
        int(match.group(1))
        for finding in cast(list[JsonObject], report["findings"])
        if (match := re.fullmatch(r"F(\d+)", str(finding.get("id", ""))))
    ]
    return f"F{max(numbers, default=0) + 1}"


def _log_finding(arguments: JsonObject, context: ToolContext) -> str:
    path = _report_path(context)
    report = _load(path)
    findings = cast(list[JsonObject], report["findings"])
    fid = str(arguments.get("id", "")).strip() or _next_id(report)
    where = f"finding {fid}"
    problems: list[str] = []
    entry: JsonObject = {"id": fid}
    for field in ("title", "description", "impact", "remediation"):
        paired = _pair(where, field, str(arguments.get(f"{field}_en", "")), str(arguments.get(f"{field}_ar", "")), problems)
        if paired is not None:
            entry[field] = paired
    entry["severity"] = str(arguments.get("severity", "")).strip().lower()
    entry["wstg"] = str(arguments.get("wstg", "")).strip()
    if str(arguments.get("owasp", "")).strip():
        entry["owasp"] = str(arguments["owasp"]).strip()
    steps_ar = str(arguments.get("steps_ar", "")).strip()
    steps = str(arguments.get("steps", "")).strip()
    # Reproduction steps are commands and addresses, which stay Latin in both PDFs, so the Arabic
    # version is optional here. Every other prose field needs both languages.
    entry["steps"] = {"en": steps, "ar": steps_ar} if steps_ar else steps
    for field in ("request", "response"):
        if str(arguments.get(field, "")).strip():
            entry[field] = str(arguments[field]).strip()
    if str(arguments.get("poc", "")).strip():
        entry["poc"] = str(arguments["poc"]).strip()
    shots = arguments.get("screenshots")
    if isinstance(shots, list):
        entry["screenshots"] = [str(shot) for shot in shots]
    # The id being updated is not a duplicate of itself, so it is left out of the set.
    problems.extend(
        _validate_finding(where, entry, context, {str(other.get("id")) for other in findings if str(other.get("id")) != fid})
    )
    if problems:
        return "Not saved. Fix these and call log_finding again with the same id:\n" + "\n".join(
            f"- {item}" for item in problems
        )
    findings[:] = [other for other in findings if str(other.get("id")) != fid] + [entry]
    report["findings"] = list(findings)
    chain_en, chain_ar = str(arguments.get("chain_en", "")).strip(), str(arguments.get("chain_ar", "")).strip()
    if chain_en or chain_ar:
        chains = cast(list[JsonObject], report["attack_chains"])
        chains.append({"en": chain_en, "ar": chain_ar})
        report["attack_chains"] = list(chains)
    _save(path, report)
    return f"Saved {where} to /work/{REPORT_FILE} ({len(findings)} finding(s) now in the report). {_tally(report)}"


def _log_report_meta(arguments: JsonObject, context: ToolContext) -> str:
    path = _report_path(context)
    report = _load(path)
    problems: list[str] = []
    if str(arguments.get("target", "")).strip():
        report["target"] = str(arguments["target"]).strip()
    for field in ("scope", "summary"):
        english, arabic = str(arguments.get(f"{field}_en", "")), str(arguments.get(f"{field}_ar", ""))
        if english.strip() or arabic.strip():
            paired = _pair(f"the report", field, english, arabic, problems)
            if paired is not None:
                report[field] = paired
    if not str(report.get("target", "")).strip():
        problems.append("the report: 'target' is empty — name the system you assessed")
    if problems:
        return "Not saved. Fix these and call log_report_meta again:\n" + "\n".join(f"- {item}" for item in problems)
    _save(path, report)
    missing = [field for field in ("scope", "summary") if not isinstance(report.get(field), dict)]
    note = f" Still missing: {', '.join(missing)}." if missing else " The report header is complete."
    return f"Saved the report header to /work/{REPORT_FILE}.{note} {_tally(report)}"


def _report_status(arguments: JsonObject, context: ToolContext) -> str:
    """A cheap self-check before submit_result: what is in the report, and what the check will still object to."""
    path = _report_path(context)
    if not path.is_file():
        return (
            f"/work/{REPORT_FILE} does not exist yet. Confirm a finding, then call log_finding for it — "
            "that creates the report. Do not leave the report for the end of the job."
        )
    report = _load(path)
    lines: list[str] = [f"/work/{REPORT_FILE} now holds:"]
    lines.append(f"  target: {str(report.get('target', '')).strip() or '(empty)'}")
    for field in ("scope", "summary"):
        value = report.get(field)
        state = "filled" if isinstance(value, dict) and str(value.get("en", "")).strip() else "MISSING"
        lines.append(f"  {field}: {state}")
    problems: list[str] = []
    if not str(report.get("target", "")).strip():
        problems.append("report.json: 'target' is empty")
    for field in ("scope", "summary"):
        value = report.get(field)
        if not isinstance(value, dict):
            problems.append(f"report.json: '{field}' must be an object with 'en' and 'ar' text")
        else:
            problems.extend(
                item
                for item in [
                    f"report.json: '{field}.en' is empty" if not str(value.get("en", "")).strip() else "",
                    f"report.json: '{field}.ar' is empty" if not str(value.get("ar", "")).strip() else "",
                    f"report.json: '{field}.ar' has no Arabic letters"
                    if str(value.get("ar", "")).strip() and not ARABIC.search(str(value.get("ar", "")))
                    else "",
                ]
                if item
            )
    findings = cast(list[JsonObject], report["findings"])
    seen: set[str] = set()
    for finding in findings:
        fid = str(finding.get("id", "")).strip() or "?"
        problems.extend(_validate_finding(f"finding {fid}", finding, context, seen))
        title = finding.get("title")
        heading = f"  {fid}: {str(finding.get('severity', '?'))}"
        if isinstance(title, dict):
            heading += f" — {str(title.get('en', ''))[:70]}"
        lines.append(heading)
    chains = cast(list[JsonObject], report["attack_chains"])
    lines.append(f"  attack_chains: {len(chains)} entries")
    if not findings:
        problems.append("report.json: 'findings' is empty — no confirmed vulnerability has been logged yet")
    lines.append("")
    lines.append(_tally(report))
    if problems:
        lines.append("The report_structure check would object to:")
        lines += [f"- {item}" for item in problems]
    else:
        lines.append("The report is complete: nothing left to fix before submit_result.")
    return "\n".join(lines)


_BILINGUAL_ARGS: JsonObject = {
    "type": "string",
    "description": "The English text. Plain language, no jargon.",
}
_ARABIC_ARGS: JsonObject = {
    "type": "string",
    "description": "The same thing in real Arabic — never the English pasted in. Keep commands, URLs, header names and WSTG/OWASP ids in Latin.",
}

TOOLS: tuple[Tool, ...] = (
    Tool(
        name="log_finding",
        title="Log a confirmed finding",
        description=(
            "Add (or update) one confirmed finding in /work/report.json, and get the running severity tally back. "
            "Use this the MOMENT a finding is confirmed — the report is built incrementally, never written in one "
            "piece at the end. Give both languages for title, description, impact and remediation; 'steps' may be "
            "plain English (commands stay Latin). Proof is required: a 'poc' path under /work, or 'request' and "
            "'response'. Nothing is saved when something is wrong; the answer names exactly what to fix."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "required": ["severity", "wstg", "title_en", "title_ar", "description_en", "description_ar",
                         "impact_en", "impact_ar", "steps", "remediation_en", "remediation_ar"],
            "properties": {
                "id": {"type": "string", "description": "Finding id like F1. Omit to take the next free one"},
                "severity": {"enum": list(SEVERITIES), "description": "Critical/High/Medium/Low on CVSS-like reasoning"},
                "wstg": {"type": "string", "description": "OWASP WSTG id, e.g. WSTG-ATHZ-04 for IDOR"},
                "owasp": {"type": "string", "description": "Optional OWASP Top 10 2021 mapping, e.g. A01:2021 Broken Access Control"},
                "title_en": _BILINGUAL_ARGS, "title_ar": _ARABIC_ARGS,
                "description_en": _BILINGUAL_ARGS, "description_ar": _ARABIC_ARGS,
                "impact_en": _BILINGUAL_ARGS, "impact_ar": _ARABIC_ARGS,
                "steps": {"type": "string", "description": "Numbered steps to reproduce, with the exact commands"},
                "steps_ar": {"type": "string", "description": "Optional Arabic version of the steps"},
                "request": {"type": "string", "description": "The raw request that proves it"},
                "response": {"type": "string", "description": "The raw response that proves it"},
                "poc": {"type": "string", "description": "Path of the saved PoC under /work, e.g. pocs/idor_basket.sh"},
                "screenshots": {"type": "array", "items": {"type": "string"}, "description": "Paths of screenshots under /work"},
                "remediation_en": _BILINGUAL_ARGS, "remediation_ar": _ARABIC_ARGS,
                "chain_en": {"type": "string", "description": "Optional: an attack chain this finding completes, ordered steps -> combined impact"},
                "chain_ar": {"type": "string", "description": "The same chain in Arabic"},
            },
        },
        run=_log_finding,
    ),
    Tool(
        name="log_report_meta",
        title="Log the report header",
        description=(
            "Set the target, scope and summary of /work/report.json. Call it once early (right after the first "
            "finding) and again whenever the story changes, so a usable report exists from the start."
        ),
        parameters={
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "target": {"type": "string", "description": "The base URL or IP:port you were asked to assess"},
                "scope_en": _BILINGUAL_ARGS, "scope_ar": _ARABIC_ARGS,
                "summary_en": _BILINGUAL_ARGS, "summary_ar": _ARABIC_ARGS,
            },
        },
        run=_log_report_meta,
    ),
    Tool(
        name="report_status",
        title="Check the report",
        description=(
            "Show what /work/report.json holds, the severity tally to submit, and exactly what the report_structure "
            "check would still object to. Cheap; call it before submit_result, and whenever you lose track of the counts."
        ),
        parameters={"type": "object", "additionalProperties": False, "properties": {}},
        run=_report_status,
    ),
)
