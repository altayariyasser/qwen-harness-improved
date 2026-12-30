# Improvements made to the harness

Goal: a capable model must finish the Juice Shop pentest **and deliver a complete, correct report**
within a realistic turn/time budget. The last run found ~12 vulnerabilities and wrote 7 working PoCs,
but hit the 400-turn limit in all 3 attempts and never produced `report.json`, so it scored "did not
succeed". Every change below targets that failure.

---

## 1. Make the model actually finish and report (the main failure)

### 1.1 Incremental reporting tools — `plugins/report_log.py` (new)

The single biggest cause of the failure: the report was one giant all-at-the-end deliverable. A model
that hunts for 390 turns and then has to write a fully bilingual, 12-finding JSON document in a few
turns will not finish. Three new tools split it into small pieces:

- **`log_finding`** — add or update ONE confirmed finding, the moment it is confirmed. Takes flat
  `title_en`/`title_ar`, `description_en`/`description_ar`, `impact_en`/`impact_ar`,
  `remediation_en`/`remediation_ar`, plus `severity`, `wstg`, `steps` and the proof (`poc` path, or
  `request` + `response`). It validates the entry **exactly the way the `report_structure` check will**
  (same rules, same wording), refuses to save anything that would fail, and answers with the running
  severity tally so the submitted counts always match the report. `chain_en`/`chain_ar` record an
  attack chain in the same call. Re-calling with the same `id` corrects an entry.
- **`log_report_meta`** — set `target`, `scope`, `summary` (both languages). Call once after the first
  finding, and again whenever the story changes.
- **`report_status`** — show what the report holds, the tally to submit, and **exactly what the check
  would still object to**. A cheap self-check before `submit_result`.

The file stays valid JSON at every moment (a skeleton exists from the first finding), so **a usable
partial report survives an early cutoff** — the "staged deliverable" requirement. A broken or
half-written `report.json` is repaired, not fatal: the findings already saved are kept.

Why this works where "write it at the end" did not: the cost of reporting is spread over the whole run
(one cheap call per finding, right after the PoC is saved), the bilingual requirement is met field by
field instead of all at once, and there is no final 20-turn cliff to fall off.

### 1.2 The agent now tells the model to report as it goes — `agents/pentest.md`

- The three tools are in the agent's tool list; `report_template` is in its skills.
- The "Reporting" section is rewritten: **build the report as you go, never at the end**, with the
  three-step loop (log the finding the moment it is confirmed → `log_report_meta` once early →
  `report_status` before submitting).
- New "Budget discipline" section: what to do when a budget notice arrives, and that whole-filesystem
  searches / brute force / very large scans are almost never worth their cost.

### 1.3 Budget pacing notices — `qwen_harness/session.py`, `prompts/budget.md` (new)

The model had no idea how much of its budget was gone until the wrap-up warning at the very end. Now
one plain user message arrives at **25%, 50% and 75%** of the budget (turns or time, whichever is
closer to its end), each exactly once, saying what is left and telling it to log unlogged findings now
and drop side quests. It is a notice, never a halt, and it **stands down when the wrap-up warning is
due** so it cannot spend the last turns it is meant to save.

### 1.4 The brief states the budget up front — `qwen_harness/job.py`, `prompts/brief.md`

The first message now says how many turns and minutes the job has, and that notices will arrive at the
quarter/half/three-quarter marks. (Wording deliberately avoids starting with "You have", which is the
reserved opening of the wrap-up warning.)

### 1.5 The wrap-up warning now tells it HOW to finish — `prompts/wrap_up.md`

It was one sentence ("stop exploring, submit"). It is now a three-step recipe: log what you have
confirmed right away (`log_report_meta`, then `log_finding` for each unlogged finding), call
`report_status` and fix exactly what it names, then submit with the counts it shows. A short, honest,
complete report of what is really proven beats a longer one that never arrives.

### 1.6 Sweeps and the final report step use the tools too — `qwen_harness/sweeps.py`

The extra hunting passes and the final report pass now say "log each finding the moment it is
confirmed — one call per finding, never a batch at the end" and "call `report_status`, fix only what
it names", instead of describing a monolithic end-of-run report.

### 1.7 Relaxed the hardest part of the bilingual bar — `checks/report_structure.py`, `skills/report_template.md`

`steps` (reproduction steps) may now be a plain string. Steps are commands, paths and addresses, which
read the same in both languages; the PDF renderer already renders a plain string on both sides
(`report.py::_bi`), so nothing else had to change. Every *prose* field (title, description, impact,
remediation, summary, scope, chains) still requires real Arabic — that bar stays, because it is what
makes the Arabic PDF useful.

### 1.8 Fixed a cutoff race that killed runs without a chance to report — `qwen_harness/session.py`

Real bug found while testing: when the time budget ran out **during** a turn, the loop returned
`out_of_time` immediately — the wrap-up warning was never sent, so the model never got the chance to
hand in what it had. That is exactly the "found 12 vulns, delivered nothing" outcome. Now the deadline
check first sends the wrap-up warning (one last turn to report), and only ends the job on the next pass
if it is still over. Verified with a repeated-run test that failed ~1 in 6 before and passes 12/12 now.

---

## 2. Cut wasted effort

### 2.1 Lower default command timeout — `qwen_harness/tools/_command.py`, `tools/python.py`, `tools/shell.py`

600 s → **120 s**. The observed failures were a filesystem-wide `grep /` and a brute-force RSA
factorization, both of which burned a full 600 s for nothing. Two minutes is enough for nearly every
useful command in an assessment; the model can still pass a larger `timeout_seconds` when it truly
needs one. The timeout message now also says *why* it was stopped and what to do instead (narrow it to
the target; never search the whole filesystem).

### 2.2 A notice when one command eats the budget — `qwen_harness/guard.py::slow_command`

When a command takes ≥ 60 s **and** ≥ 5% of the whole job budget, the tool result gets one appended
sentence naming the cost ("that one command took 240 seconds, about 10% of the whole job budget, and
about 90 minutes are left") and steering away from the pattern. Not a stop: some long commands are
worth it, but the model should know the price. Wired in `session.py::_use_tool`, and traced as a
"Noticed a costly command" node so it is visible in the graph.

### 2.3 Stall detection unchanged but documented

`same_error_limit` was already raised to 8 for pentest (a target happily returns the same error page to
many payloads); `same_result_limit` stays at 3 because an identical call with identical output and no
file change in between is a real loop. I left these alone — they were already tuned, and loosening them
further would let real loops run.

---

## 3. Recommended additions (tools / skills)

### Added now (clearly worth it)

- **`plugins/report_log.py`** (the three tools above) — the single highest-impact addition.
- **`report_template` skill in the agent's skill list** — it was already written but not listed in
  `agents/pentest.md`, so the agent never saw it in its skill index. Now it is, and the skill itself is
  rewritten around the incremental workflow.

### Recommended next (not added — judged lower value per line of code)

- **A `screenshot_evidence` helper** that pairs `browser_screenshot` with a finding id and checks the
  file exists — would remove one more class of "screenshots[0] not found" rejections. Small win; the
  existing `log_finding` already validates the paths, so the model gets the error either way.
- **A `wstg_lookup` tool** mapping a category id to its scenarios — would help correct WSTG citations.
  The skills already carry the exact ids, so this is convenience, not capability.
- **A skill on "when to stop hunting"** (a triage table: what a confirmed finding is worth by
  severity, what a side quest is worth) — the budget notices and the agent's Budget discipline section
  now cover this in prose; a dedicated skill would repeat it.

---

## 4. Real bugs fixed

1. **`providers.py` — HTTP 429 on `/models` was fatal.** Confirmed the fix is present in this copy
   (`retryable=response.status >= 500 or response.status == 429`) and kept it, with a comment
   explaining why: rate limiting clears on its own, and treating it as fatal kills a run on a busy
   free tier before it starts.
2. **`session.py` — the cutoff race** (see 1.8): a run could end `out_of_time` without the wrap-up
   warning ever being sent.
3. **`session.py` — budget notice fired on turn 1** when only a turn limit was set: the time axis
   defaulted to "fully spent" (`else 1.0`) instead of "does not apply" (`else 0.0`), so the model was
   told "25% of the budget is used" on its first turn.
4. **`plugins/report_log.py` — validation results were discarded.** `_log_finding` called
   `_validate_finding` and threw away the problems it returned, so invalid findings (missing PoC, no
   proof, English pasted as Arabic) were saved silently and only rejected later by the check. Now the
   problems are collected and the entry is refused with the exact fix.
5. **`plugins/report_log.py` — an entry could not be updated.** The id being updated was in the
   "already used ids" set, so correcting a finding always failed as a duplicate id. The set now
   excludes the id being written.
6. **`session.py::state_from_json` — resumability.** Fields were read with `raw[...]`, so a checkpoint
   from an older version (missing a newer field) made the run unresumable. Now every field falls back
   to its empty value, including the new `budget_notices`.
7. **`session.py` — a lost docstring** on `_time_left` (project convention: one-line docstring per
   module/function) was restored, and a float/str name clash that broke `mypy --strict` was fixed.

---

## 5. Verification

- `uv run --no-dev mypy --strict qwen_harness plugins` → **Success: no issues found in 59 source files**.
- `uv run --no-dev python -m unittest discover -s tests -p 'test_*.py'` → 234 tests, **the same 12
  failures + 17 errors as the untouched baseline** (pre-existing: PDF renderer binary missing, and
  environment-dependent app tests). No regressions; 17 new tests added.
- New `tests/test_report_log.py` (17 tests) covers: a finding is saved the moment it is confirmed; the
  report is valid JSON before any finding exists; English pasted as Arabic is refused and nothing is
  saved; a missing PoC / no proof at all is refused; ids are unique and reused to update; a chain is
  recorded with the finding that completes it; the tally tracks severities and PoCs; `report_status`
  names exactly what the check would object to; a broken report file is repaired; **the saved report
  passes the real `report_structure` check**; each budget threshold fires once; no notice without a
  budget; no notice when the wrap-up warning is due instead; a costly command is called out; a short
  command and no deadline are silent.
- End-to-end smoke test: `log_report_meta` → two `log_finding` calls → `report_status` → the report
  renders through the real `data_from_report_json` with correct bilingual fields, counts and PoC.
- The previously flaky `test_time_limit_warns_first_then_stops_and_continue_works` was run 12× in a
  row after the cutoff-race fix: 12/12 pass (it failed ~1 in 6 before).

---

## 6. What I would do next (out of budget)

- Add a `pentest` evaluation case that runs the whole flow against a stub target and asserts the report
  exists and passes `report_structure` — the real proof that these changes work end to end.
- Consider making `finding_sweeps` (the extra hunting passes) shrink automatically when the budget
  notices show the run is behind, so a slow run spends its last quarter reporting rather than hunting.
- The `report_status` tally could also verify `confirmed_with_poc` against the files in `/work/pocs`,
  the way `vuln_poc_replay` does, so the model catches a mismatch before submitting.
