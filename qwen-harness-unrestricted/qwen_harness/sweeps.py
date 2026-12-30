"""Turn one request into several hunting passes plus a final combined report, when sweeps are asked for."""

SWEEP_STEP = (
    "This is another pass of the same assessment, in the same workspace and session as before. "
    "You have already found and reported some problems. Do not repeat them. "
    "Now go wider and deeper to find DIFFERENT, not-yet-reported vulnerabilities: revisit areas and techniques "
    "you did not fully explore, follow leads you set aside, and try to chain smaller weaknesses into bigger ones. "
    "Add any new confirmed finding (each with request+response proof and a saved PoC) to /work/report.json with "
    "log_finding the moment it is confirmed — one call per finding, never a batch at the end. "
    "If you are confident nothing new remains, say so briefly and submit the current counts."
)

FINAL_REPORT_STEP = (
    "Finish the report now. Call report_status to see what /work/report.json already holds and exactly what is "
    "still missing, then fix only that: log_report_meta if the target, scope or summary is not filled, and "
    "log_finding for any confirmed finding from the passes that is not logged yet, de-duplicated. Write real Arabic "
    "for every prose field (title, description, impact, remediation, summary, scope, and each attack chain) — not the "
    "English pasted in — keeping commands, URLs and WSTG/OWASP ids in Latin. Write the summary as a plain-language "
    "story of what was tested and what it means. Reference your saved PoCs and screenshots in each finding. Then "
    "submit the combined totals, making sure the per-severity counts match the findings in report.json."
)


def expand_steps(steps: tuple[str, ...], finding_sweeps: int) -> tuple[str, ...]:
    """Keep the user's steps, then add (finding_sweeps - 1) extra hunting passes and one final report pass.

    finding_sweeps counts total hunting passes: the user's own steps are the first pass, so one sweep means no
    change at all. A value below one is treated as one.
    """
    extra_passes = max(finding_sweeps, 1) - 1
    if extra_passes == 0:
        return steps
    return (*steps, *(SWEEP_STEP for _ in range(extra_passes)), FINAL_REPORT_STEP)
