# Reports

Save the results as a Markdown or JSON file. Use Markdown to hand over the results, and JSON to read them with other tools or to see all of the evidence. The report text is in Korean.

## Save a report

Run these commands while the server is running. The report contains the current results as they are, so finish the `확인필요` (Needs review) items and the `수동 점검표` (Manual checklist) first.

```bash
xraygun report -o report.md                             # everything
xraygun report --sections summary,fail -o summary.md    # selected sections only
xraygun report --format json -o report.json             # JSON, always complete
```

- Without `-o`, the report goes to standard output. An existing file with the same name is overwritten without asking.
- If the server is not at the default address (`http://127.0.0.1:8765`), add `--server URL`.
- You can also choose sections, preview and save the report in the `보고서` (Report) tab of the dashboard and the TUI.

Reports contain the passwords, tokens and personal data found in the app, in raw form. Even a report with only `summary` shows up to 40 characters of exposed values, so short passwords and phone numbers appear in full. Check the recipient and the contents before you send a report, and delete the file when the assessment is over. The warning about raw values stays at the top whichever sections you choose.

## Markdown report

The top of the report lists the project, the app and its version, the device, the checklist, the versions of the standards and the time of creation. The sections below follow in the order of the table. Pass the names in the left column to `--sections`, separated by commas.

| Name | Heading in the report | Contents |
|---|---|---|
| `summary` | `요약` (Summary) | Number of items per verdict, progress, vulnerabilities to fix first, status per category |
| `fail` | `취약점` (Vulnerabilities) | For each vulnerability: the reason, evidence found in this app, how it is exploited, expected damage, how to fix it, how to retest it, and the standard numbers |
| `review` | `사람이 확인할 항목` (Items to review) | Items with suspicious evidence, items to check yourself, and items that could not be checked with the reason |
| `checklist` | `수동 점검표` (Manual checklist) | How to check the items that need a person, hints found by the tool, and the results |
| `pass` | `양호·해당없음 항목` (Pass and N/A items) | The reason for each verdict |
| `manual` | `직접 확인한 저장소` (Stores checked by hand) | Results and comments for stores marked `[수동]` (manual), which the tool cannot read, and those that still have no result |
| `items` | `항목별 결과` (Results by item) | Severity, status, standard numbers and note of every item |
| `environment` | `점검 환경` (Test environment), `아티팩트` (App file) | Device information, and the hash, version and signer of the app file |
| `hooks` | `후킹 관찰` (Hook observations) | Hook sessions, scripts used with their record counts, and when bypass scripts were on |
| `traffic` | `트래픽 요약` (Traffic summary) | Capture sessions, servers contacted, certificate pinning assessment |
| `dumps` | `덤프 목록` (Dumps) | Type, size and time of each dump. Dumped values are not included |
| `history` | `항목별 판정 기록` (Verdict history by item) | Who decided and when, notes, the result of each check, the last 10 history entries |
| `evidence` | `증적 원문` (Raw evidence) | Evidence saved by the checks |

`history` and `evidence` cover only items that are vulnerable, need review or ended in an error. If you choose both, they are merged into one section, `항목별 판정 기록과 증적 원문`.

### How to read it

- In the evidence tables, a value in bold is the raw text that led to `취약` or `확인필요`.
- Vulnerabilities to fix first are sorted by severity, number of exposed values, ease of exploitation and amount of evidence.
- Items on the manual checklist are counted separately from the totals in the summary. They move to the results only if they are judged vulnerable or end in an error.
- Items that could not be checked, and manual checklist items marked `남음` (remaining), have not passed.
- If the summary shows `현재 앱·판정 기준의 것이 아닌 결과가 남은 항목` (items with results from another build or older rules), check those items again and save a new report.
- Sections for features you did not use, such as hooking or traffic, are left out even if you choose them.

### Length limits

The JSON report has the complete findings and evidence.

| Content | Included |
|---|---|
| Evidence table of one vulnerability | 30 rows |
| Table of other values and behavior to check | 10 rows |
| One value in an evidence table | 300 characters |
| Evidence of one item | 120 lines |
| Table of servers contacted | 30 servers |

Screenshots are not part of the report. The `screenshots/` folder in the evidence folder keeps only the latest 20 images per app, so copy any image you want to attach.

## JSON report

The JSON report contains all findings, evidence and history without cuts. This example shows only a part of it.

```json
{
  "format": "xraygun-report",
  "format_version": 4,
  "generated_at": "2026-11-13T10:45:12+09:00",
  "project": "Example App",
  "target": {"platform": "android", "package": "com.example.app"},
  "artifact": {"name": "base.apk", "sha256": "...", "version": "1.4.2"},
  "items": [
    {
      "id": "STORAGE-01",
      "severity": "high",
      "status": "fail",
      "status_ko": "취약",
      "locked": true,
      "note": "...",
      "findings": [
        {
          "where": "shared_prefs/auth.xml",
          "name": "user_pw",
          "value": "P@ssw0rd!",
          "exposed": true,
          "spans": [[0, 9]],
          "check": "adb.prefs_plaintext"
        }
      ]
    }
  ]
}
```

To list only the IDs of vulnerable items with `jq`:

```bash
jq -r '.items[] | select(.status == "fail") | .id' report.json
```

Top-level keys:

| Key | Contents |
|---|---|
| `format_version` | Format number. Check it when you read the file with another tool |
| `target`, `device`, `environment`, `artifact` | Target app, device connection, test environment, app file |
| `summary` | Number of items per verdict. `results` covers the results and `manual_list` the manual checklist |
| `items` | Results by item |
| `hooks`, `traffic` | Hooking and traffic. `null` if not used |
| `dumps`, `manual` | List of dumps and stores checked by hand. An empty list (`[]`) if there is no data |
| `checklist`, `standards`, `standards_versions` | Checklist categories, titles and URLs of the standards, versions of the standards |

Main keys in `items`:

| Key | Contents |
|---|---|
| `status`, `severity` | Verdict (`pass`, `fail`, `review`, `na`, `pending`, `running`, `error`) and severity. Keys ending in `_ko` hold the Korean names |
| `lane` | `result` for the results, `manual` for the manual checklist |
| `suspect` | `true` if a `review` item has suspicious evidence |
| `findings` | Evidence found: location (`where`), name (`name`), value (`value`), whether it is exposed (`exposed`) and which parts of the value are exposed (`spans`) |
| `explain` | Description of the vulnerability and how to fix it. `null` for items you added yourself |
| `results` | Result and evidence of each check. If a result no longer applies, for example because it came from a previous build, `stale` holds the reason |
| `locked`, `note`, `updated_by` | Whether the tester fixed the verdict, the note, and who decided |
| `history`, `pinned` | Verdict history and evidence pinned by the tester |
| `order` | Sort key for what to fix first. Smaller values come first |

The other keys are described in the [report format section of the design document](../../SPEC.md#1316-보고서-형식-버전-4-xraygunreportpy) (Korean).

### JSON that is not a report

If you choose JSON in the `보고서` tab of the dashboard, the button reads `점검 상태 저장` (Save assessment state). This button and `xraygun status --json` save the current state of the server, not a report, and use different keys. For the format above, use `xraygun report --format json` or the `보고서` tab of the TUI.
