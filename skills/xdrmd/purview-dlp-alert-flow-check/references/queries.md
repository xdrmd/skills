# Queries, files and fields

Read this in steps 1 to 3. Every call here is a read. Save each reply unchanged.

## Step 1: Graph alerts_v2, 30 days

- Request: `GET https://graph.microsoft.com/v1.0/security/alerts_v2?$filter=serviceSource eq 'dataLossPrevention' and createdDateTime ge <UTC midnight 30 days back, for example 2026-11-22T00:00:00Z>`. The script counts alerts from that midnight, the same start as the behavior bins, so both cover up to 31 UTC days (`window_start`).
- Permission: `SecurityAlert.Read.All`, application or delegated. Delegated also needs Security Reader, Global Reader, Security Operator or Security Administrator.
- The list supports `$filter` (on `createdDateTime`, `serviceSource`, `status` and others), `$top`, `$skip` and `$count`. It does not list `$select`, so the pages hold the full alert, with user evidence and titles.
- No status filter: a resolved alert also reached the queue, and it counts.
- Paging: follow `@odata.nextLink` until it is absent. Save every page as `alerts-30d.json`, a list of page objects in order. A leftover `@odata.nextLink` on the last page makes the source `partial`. An error body, or an entry in `value` that is not an object or has no `id`, makes it `error`. A DLP alert with an unparseable `createdDateTime` is not counted and makes the source `partial` (`bad_time`).
- Fallback: a public Microsoft Q&A thread (link in "Microsoft pages read") reports that one tenant saw the `serviceSource` value rejected with "not a valid enumeration type constant". If you get that 400, filter on `createdDateTime` alone. The script keeps only `serviceSource` = `dataLossPrevention` and counts the rest in `dropped_non_dlp`.
- Graph reads DLP alerts only where they reach Microsoft Defender XDR. If the Defender portal shows no Purview DLP alerts at all, this source shows 0 even when Purview raised alerts (verify in your tenant).

The script reads `id`, `serviceSource`, `status`, `createdDateTime` and, for the policy hint only, `title`. It writes none of them out except counts.

## Step 2: Office 365 Management Activity API, DLP.All, 7 days

- Root: `https://manage.office.com/api/v1.0/<tenant_id>/activity/feed`. Permission: `ActivityFeed.Read` (application). Do not grant `ActivityFeed.ReadDlp`: Microsoft's reference says DLP sensitive data needs the "Read DLP sensitive data" permission, which this check never needs. The scope name `ActivityFeed.ReadDlp` is not on that page (verify in your tenant). If `DLP.All` returns 403 with `ActivityFeed.Read` alone, record why before you add it (verify in your tenant).
- Subscription: `GET {root}/subscriptions/list`. Save the reply as `subscriptions.json`. The script needs `DLP.All` with `status` `enabled`. `DLP.All` listed more than once with different status is unknown (finding `subscription-conflict`), never enabled. A reply that is an error body (a 403 means no `ActivityFeed.Read`) or not a list makes the feed `error` with its own `why`: the subscription state is unknown, never "not enabled". Content exists only from the time the subscription started. Starting it (`POST {root}/subscriptions/start?contentType=DLP.All`) is an admin's one-time setup, outside this skill.
- Content: 7 windows of 24 hours or less, from 7 days ago plus 30 minutes (the start may not be more than 7 days back) to now. For each: `GET {root}/subscriptions/content?contentType=DLP.All&startTime=<start>&endTime=<end>&PublisherIdentifier=<your tenant GUID>`. Follow the `NextPageUri` header until it is absent. Then get every `contentUri` in the lists. Fetch a `contentUri` only when its host is `manage.office.com` and its path starts with `/api/v1.0/<your tenant_id>/activity/feed/`. Skip any other URI and report it. On a 429, wait and retry that call.
- Save `feed-7d.json` as `{"windows": [{"start": "...", "end": "...", "complete": true}], "records": [...all records...]}`. Set `complete: true` on a window only when every page and every blob of it arrived. The script needs complete windows from 7 days ago plus 1 hour to the newest window's end, with no hole, and the newest window must end within 2 hours of the run. A hole or an old pull makes the source `partial`: pull again. A DLP record with an unparseable `CreationTime` is not counted and makes the source `partial` (`bad_time`). A record or window that is not an object makes the source `error`.
- If you run purview-dlp-triage in the same run, it can read the same feed file.

Fields the script reads from each record: `Id` (an exact copy counts once; two DLP records with one `Id` and different content make the source `error`, `records_conflicting`; a DLP record with no `Id` is counted and shows in `records_no_id`), `CreationTime`, `Operation` (`DlpRuleMatch` is a rule match, `DlpRuleUndo` an undo, `DlpInfo` a user's false positive report), `Workload`, `UserId` (counted, never written out) and `PolicyDetails[].PolicyName`. It never reads `SensitiveInformationDetections`. Records whose `Operation` is not exactly one of the three DLP operations are dropped before the `Id` check, so a record of another kind never hides a DLP record. A record with no `Operation`, or one that contains "dlp" in another spelling (`dlpRuleMatch`), is counted in `records_unknown_op` and makes the source `partial`. Other operations are counted in `records_other_op`.

Endpoint DLP events may arrive in `Audit.General` (record type `DLPEndpoint`) in place of `DLP.All` (verify in your tenant). If so, `by_workload` shows no endpoint matches, and endpoint alerts look like alerts with no rule match.

## Step 3: advanced hunting, BehaviorInfo, 30 days

- Why: Microsoft documents a built-in alert tuning rule, in effect since early October 2026, that sets DLP signals as behaviors in place of alerts in Defender XDR. Per that doc they do not reach the alert queue, and they stay in the advanced hunting tables `BehaviorInfo` and `BehaviorEntities`. To see them as alerts again, disable the rule under Settings > Microsoft Defender XDR > Alert tuning. Source: https://learn.microsoft.com/en-us/defender-xdr/dlp-investigate-alerts-defender (read Dec 22, 2026; not seen in a tenant: verify in your tenant).
- `BehaviorInfo` is in preview, is not available in GCC, and gets records from Defender for Cloud Apps and UEBA (Microsoft's table page). Advanced hunting keeps 30 days of data by default.
- Request: `POST https://graph.microsoft.com/v1.0/security/runHuntingQuery` with `{"Query": "<the query below>", "Timespan": "P30D"}`. Permission: `ThreatHunting.Read.All`. As an application permission it reads every advanced hunting table. A delegated sign-in by the analyst keeps it to their own Defender roles. Save the whole reply as `hunting-30d.json`. A 403 or an error body means no baseline, never a count of 0.
- The query counts only. It returns no account, device or title column:

```
BehaviorInfo
| where Timestamp > ago(30d)
| summarize Behaviors = count() by Day = bin(Timestamp, 1d), ServiceSource, DetectionSource, ActionType
```

- The reply has `schema` and `results`. Microsoft's own examples show column names in both cases (`Timestamp` and `timestamp`), so the script reads them in any case, and it reads a count given as a string of ASCII digits. Any other count (negative, decimal, true or false, other digits) makes the source `error`. A row whose columns disagree (`Behaviors` and `count_` with different values, or one column in two cases with different values) is not counted and leaves the behavior count unconfirmed (`rows_conflicting`, finding `hunting-rows-conflict`). A row with no `ServiceSource` and no `DetectionSource` is not counted as DLP or as not DLP: it leaves the count unconfirmed too (`behaviors_no_source`, finding `hunting-rows-no-source`). A reply with no row of any source makes the behavior count unconfirmed (`hunting-table-empty`), also with `--dlp-source`. Daily bins keep the reply small. Advanced hunting returns at most 100,000 rows (verify in your tenant): a reply that large is marked `partial`.
- Which value marks a DLP source: Microsoft's DLP page shows the filter value "Microsoft Data Loss Prevention" and "Service Source : Data Loss Prevention" in the portal. The column value in `BehaviorInfo` is not documented (verify in your tenant). By default the script counts a row when `ServiceSource` or `DetectionSource` contains "data loss prevention", in any case, and marks the result unconfirmed. Look at `sources_seen` once. When you know the exact value, pass it with `--dlp-source "<value>"`. Only then can a zero mean zero. If rows that look like DLP do not equal the value you gave, the result is unconfirmed again (`source_mismatch`, finding `dlp-source-mismatch`). A row looks like DLP when a source value contains "data loss prevention", contains "datalossprevention" once spaces and punctuation are gone (`dataLossPrevention`), or holds the word "DLP" (round 10).

## What the script writes

`flow-check.json` with `schema` (`xdrmd.dlp-flow-check/1`), `status` (`ok`, `partial`, `no-data`), `verdict`, `headline`, `sources` (per source: `state`, counts, and `why` when the state is not `ok`), `findings` (each with `code` and `line`), `daily` (one row per UTC day for 31 days: `alerts` by `createdDateTime`, `behaviors` by the query's `Day`, `rule_matches` by `CreationTime`; `null` where a source could not be read or does not reach; `partial_day` for the first and last days) and `text_flagged`. Counts only: no user, subject, file name, alert title or matched value. Policy names and source values are cleaned to one line, every run of 8 or more digits removed (any 1 to 6 characters that are not letters or digits may sit between digits, or a longer run of one hyphen, dot, underscore or space; a real date with month 1 to 12 and day 1 to 31 stays), links broken. Other ID formats can stay when the pattern misses them.

| Verdict | When |
|---|---|
| `signals-dropped` | DLP behaviors in place of alerts, rule matches with no DLP alert in 30 days, or no DLP alert for more than 24 hours while rule matches came in |
| `alerts-flow` | DLP alerts in 30 days, no drop found, and all three sources read in full: a confirmed `--dlp-source` that every DLP-looking row matches, at least one `BehaviorInfo` row of any source, no row with conflicting columns or no source value, every feed record with a known operation, and the `DLP.All` subscription read as enabled in one consistent row |
| `alerts-flow-unconfirmed` | DLP alerts and no drop found, but a source could not be read in full, the DLP source value is unconfirmed or does not match the rows, or the subscription was not read |
| `nothing-seen` | No DLP alert in 30 days and no drop found: read the findings, this is not proof of a quiet tenant |
| `unknown` | The alerts source is missing, an error or partial |

Rule matches with no alert can be by design: a rule may have no alert set, or Purview may group matches into one alert. The check shows where signals stop. The DLP lead decides whether that is intended.

## Microsoft pages read

Read on Dec 23, 2026. Each line says what the page confirms. A claim that no page confirms says "verify in your tenant" where it stands.

- https://learn.microsoft.com/en-us/defender-xdr/dlp-investigate-alerts-defender : the built-in alert tuning rule for DLP signals took effect in early October 2026; it sets them as behaviors in place of alerts, which do not appear in the incident queue; they stay in `BehaviorInfo` and `BehaviorEntities`; disable it in Settings > Microsoft Defender XDR > Alert tuning; the filter values "Microsoft Data Loss Prevention" and "Service Source : Data Loss Prevention". Not seen in a tenant: verify in your tenant.
- https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2 : `GET /security/alerts_v2`, `SecurityAlert.Read.All` least privileged (delegated and application), the four delegated roles, `$filter` on `serviceSource` and `createdDateTime`, `$count`, `$skip`, `$top` (no `$select`), `@odata.nextLink` paging.
- https://learn.microsoft.com/en-us/graph/api/resources/enums-security : `dataLossPrevention` is a `serviceSource` value.
- https://learn.microsoft.com/en-us/answers/questions/1519151/graph-security-alerts-v2-api-returns-error-for-an : a 400 "not a valid enumeration type constant" on `serviceSource eq 'dataLossPrevention'` in one tenant. Basis of the fallback.
- https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference : the root URL, `DLP.All`, `subscriptions/list`, `subscriptions/content` with windows of 24 hours or less and a start no more than 7 days back, `NextPageUri`, `PublisherIdentifier`, `ActivityFeed.Read`, "Read DLP sensitive data", 429 throttling.
- https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery : `POST /security/runHuntingQuery`, `ThreatHunting.Read.All` least privileged (delegated and application), `Query` and `Timespan` (default 30 days), a reply with `schema` and `results`. It names no row limit: the 100,000 rows above stay "verify in your tenant".
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-behaviorinfo-table : `BehaviorInfo` is in preview and not in GCC; it gets records from Defender for Cloud Apps and UEBA; the columns `Timestamp`, `ServiceSource`, `DetectionSource`, `ActionType`. It lists no `ServiceSource` values: the DLP value stays "verify in your tenant".
