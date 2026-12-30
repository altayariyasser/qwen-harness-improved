---
name: report_template
description: How to fill /work/report.json — the bilingual (English + Arabic) report the PDFs are rendered from; build it incrementally with log_finding as each finding is confirmed, never all at the end
---
## Filling the report (/work/report.json)

You do **not** write the PDF or any prose document. You fill one JSON file, `/work/report.json`, and the workspace
renders it into two official PDFs — one fully English, one fully Arabic. The `report_structure` check reads this file
and returns the exact problems to fix.

### Build it as you go — this is the rule

Write the report **incrementally, one finding at a time, the moment it is confirmed**. Never save it all for the end:
a run that hunts until the budget runs out delivers nothing. The tools keep the file valid JSON at every moment, so a
usable partial report always exists.

- **`log_finding`** — add or update ONE confirmed finding. Takes flat `title_en`/`title_ar`, `description_en`/`description_ar`,
  `impact_en`/`impact_ar`, `remediation_en`/`remediation_ar`, plus `severity`, `wstg`, `steps`, and the proof
  (`poc` path, or `request` + `response`). It validates the entry exactly as the check will, saves nothing that would
  fail, and answers with the running severity tally. `chain_en`/`chain_ar` record an attack chain in the same call.
  Call it again with the same `id` to correct an entry.
- **`log_report_meta`** — set `target`, `scope` and `summary` (both languages). Call it once after your first finding,
  and again whenever the story changes.
- **`report_status`** — show what the report holds, the tally to submit, and exactly what the check would still object
  to. Call it before `submit_result`, and whenever you lose track of the counts.

Only write `report.json` by hand with `write_file` when you need something these tools cannot express (then re-check
with `report_status`).

### Rules
- **Both languages for prose.** `title`, `description`, `impact`, `remediation`, `summary`, `scope` and each attack
  chain are objects `{"en": "…", "ar": "…"}`. Write real Arabic in `ar` that explains the same thing as `en` — never
  paste the English into `ar`. The check rejects an `ar` value with no Arabic letters.
- **`steps` may be a plain string.** Reproduction steps are commands, paths and addresses that read the same in both
  languages, so plain English is accepted and rendered as-is on the Arabic side. Add `steps_ar` if you want the Arabic.
- **Keep technical tokens in Latin, in both languages.** Commands, URLs, paths, payloads, header names, parameter
  names, WSTG/OWASP ids, product and version strings stay as-is in `en` and `ar`. The renderer isolates them so they
  read left-to-right inside the Arabic layout — do not transliterate them. Wrap inline code in `` `backticks` `` so it
  renders as code.
- **Plain-language summary.** `summary` and `scope` are a clear, simple story of what was tested and what it means —
  no jargon, short sentences.
- **One finding per confirmed vulnerability.** The number of findings and the per-severity counts must match the
  `vulns_found` and `*_count` values you submit with `submit_result`.
- **Point proof at real files.** `poc` is a path under `/work/pocs`; each `screenshots` entry is a path under `/work`
  (capture them with `browser_screenshot`). The check fails if a referenced file is missing.
- Each finding needs exploitation proof: a `poc` file, or the raw `request` and `response`. Prefer both.

### What one finding looks like

```json
{
  "id": "F1",
  "title": { "en": "Admin config exposed to any user", "ar": "إعدادات المشرف مكشوفة لأي مستخدم" },
  "severity": "critical",
  "wstg": "WSTG-ATHZ-04",
  "owasp": "A01:2021 Broken Access Control",
  "description": {
    "en": "A normal user can read the admin configuration at `/rest/admin/application-configuration`.",
    "ar": "يستطيع مستخدم عادي قراءة إعدادات المشرف عبر `/rest/admin/application-configuration`."
  },
  "impact": {
    "en": "An attacker learns internal settings and secrets they should never see.",
    "ar": "يطّلع المهاجم على إعدادات وأسرار داخلية لا يجب أن يراها إطلاقًا."
  },
  "steps": "1. Log in as a normal user.\n2. Send a GET to `/rest/admin/application-configuration`.\n3. The full config returns with HTTP 200.",
  "request": "GET /rest/admin/application-configuration HTTP/1.1\nHost: localhost:3000\nAuthorization: Bearer <user-token>",
  "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{ \"config\": { ... } }",
  "poc": "pocs/authz_admin_config.sh",
  "screenshots": ["shots/admin_config.png"],
  "remediation": {
    "en": "Enforce a server-side admin role check on this endpoint and deny other roles.",
    "ar": "افرض التحقق من دور المشرف على الخادم لهذه الوجهة وارفض بقية الأدوار."
  }
}
```

`log_finding` builds exactly this shape from its flat arguments, so you normally never write JSON by hand. When every
finding is logged and `report_status` says nothing is left to fix, call `submit_result` with the counts it shows.
