# Calls, files and the action log for exposure-fix-route

Read this at steps 2, 4, 6 and 7. Tokens come from the agent's configured connectors or environment. A Teams webhook URL lives only in the environment variable that the owner map names. Never ask the user to paste a token or a URL. Never write a token or a webhook URL to a file, a message or the log.

## 1. Open issues from earlier runs (step 2, read, save as `jira-existing.json`)

`POST https://{your-site}.atlassian.net/rest/api/3/search/jql` with `{"jql": "labels = xdrmd-exposure-fix AND statusCategory != Done", "fields": ["labels"], "maxResults": 100}`. Follow `nextPageToken` and join the `issues` lists. Scope `read:jira-work`. Atlassian removed the older `/rest/api/3/search` from Jira Cloud, so use only this endpoint. Checked Dec 25, 2026: https://confluence.atlassian.com/jirakb/run-jql-search-query-using-jira-cloud-rest-api-1289424308.html. Each issue carries one label `xdrmd-efr-<item_id>` per fix, so a fix already open is never filed twice.

## 2. The calls a batch holds (steps 4 and 7, write, only after approval)

Run `scripts/route.py calls --batch <file> --log action-log.json --config route-config.json` and make only the calls it prints, in order.

| `api` in the batch | Call | Scope |
|---|---|---|
| `jira:POST /rest/api/3/issue` | create the issue with `body`; keep the key as `{jira_key}` | `write:jira-work`, only the owner projects (verify in your tenant) |
| `slack:chat.postMessage` | `POST https://slack.com/api/chat.postMessage` with `args`, `{jira_key}` filled in. The bot must be in the channel | `chat:write` (verify in your tenant) |
| `teams:workflows-webhook` | `POST` the Adaptive Card `body` to the URL in the environment variable `env` ("Post to a channel when a webhook request is received") | none: the URL is the secret (verify in your tenant) |
| `jira:POST /rest/api/3/issue/{key}/comment` | add the comment `body` | `write:jira-work` |
| `jira:POST /rest/api/3/issue/{key}/transitions` | reopen with `body` (`{"transition": {"id": ...}}`) | `write:jira-work` |

Send the bodies exactly as they are. Add no link, button or mention.

## 3. The action log (`action-log.json`)

`{"entries": [...]}`. The agent appends; the script only reads.

- Approval: `{"type": "approval", "batch_id": "<batch_id in the file>", "batch_sha256": "<sha256 of the file bytes>", "approver": "<name>", "time": "<2026-12-21T09:10:00Z>"}`. Compute the sha256 of the file as saved, for example with `sha256sum batch.json`.
- A "no", or a yes that is taken back: `{"type": "denial", "batch_id": "<batch_id in the file>", "batch_sha256": "<sha256 of the file bytes>", "denied_by": "<name>", "time": "<2026-12-21T09:11:00Z>"}`. Append it at once. A refusal at your agent's own approval prompt is a "no": append this entry, and no call entry. It stops everything not sent yet from that batch, also if a yes comes before or after it.
- Each call: `{"type": "action", "ok": true, "action_id": "<action_id>", "api": "<api from the batch>", "time": "<ISO 8601 UTC>", "approver": "<name>", "result": {"jira_key": "<key>"}}`. A failed call gets `"ok": false` and the error code.

An approval and a denial hold exactly these keys, each as text. Never add a key such as `decision` or `note`. The time holds seconds and `Z` (or an offset such as `+02:00`): with no zone, a "no" could read as older than it is. `calls` stops on an approval or a denial with an unknown or missing key, on any entry that is not one of these three kinds, and on a key written twice. A call entry must hold `action_id` and `api` as text and `ok` as `true` or `false`, or `calls` stops: printed again, that call could file a second issue. A call logged with `"ok": false` counts as not made and is printed again. To correct an entry that stops the script, show it to the VM lead and change only its keys or its time, to what was said. Never delete an entry. Copy the `batch_id` and the hash exactly: a denial that names another batch and is not older than this one also stops it. A batch built again after a "no" needs its own yes, with the hash of the new file.

## 4. Re-check reads (step 6, read)

Save every response unchanged in `recheck.json`, keyed by `item_id` from the route state: `{"<item_id>": <response>}`.

| Source | Read | Fixed when | Permission |
|---|---|---|---|
| Spotlight | `GET /spotlight/combined/vulnerabilities/v1?filter=aid:'<aid>'+cve.id:'<cve>'` | every record `closed` | Vulnerabilities: Read (verify the FQL in your tenant) |
| Cortex Xpanse | `POST /public_api/v1/assets/get_external_service/` with `{"request_data": {"service_id_list": ["<id>"]}}` | `is_active` is `no` | as in xpanse-new-service-review |
| Security Hub CSPM | `securityhub:GetFindings` with `Id` filters for the item's `finding_ids` | `RecordState` `ARCHIVED`, or `Compliance.Status` `PASSED` | `AWSSecurityHubReadOnlyAccess` |

No record, an empty reply, a reply that misses any of the item's finding IDs, or an error is `no-data`, never fixed. A Security Hub `Workflow.Status` of `RESOLVED` alone does not count: a person can set it.

Jira, per issue key in the route state:

- `GET https://{your-site}.atlassian.net/rest/api/3/issue/{key}?fields=status` -> `issues.json` `{"<key>": <response>}`
- `GET https://{your-site}.atlassian.net/rest/api/3/issue/{key}/transitions` -> `transitions.json` `{"<key>": <response>}`

## 5. Files in your own repo, outside the run folder

`owner-map.json` (first matching rule wins; an item with no match goes to the VM lead):

```json
{"teams": {
   "team-pay": {"jira_project": "PAY", "slack_channel": "C0000PAY01"},
   "team-web": {"jira_project": "WEB", "teams_webhook_env": "XDRMD_TEAMS_WEB"}},
 "rules": [
   {"source": "spotlight", "hostname_suffix": ".pay.example.com", "team": "team-pay"},
   {"source": "spotlight", "machine_domain": "corp.example.com", "team": "team-it"},
   {"source": "xpanse", "business_unit": "web", "team": "team-web"},
   {"source": "xpanse", "domain_suffix": ".web.example.com", "team": "team-web"},
   {"source": "aws", "owner_key": "team-web", "team": "team-web"},
   {"source": "aws", "owner_key": "000000000000", "team": "team-platform"}]}
```

`route-config.json` (due dates set by the VM lead):

```json
{"jira_issue_type": "Task", "reopen_transition": "Reopen",
 "spotlight_tiers": ["P1", "P2"], "xpanse_verdicts": ["risky"],
 "aws_buckets": ["kev-and-exposed", "exploit-and-exposed", "critical-posture-on-exposed"],
 "due_days": {"xpanse": 7, "aws": {"kev-and-exposed": 7, "exploit-and-exposed": 14, "critical-posture-on-exposed": 14}},
 "approvers": {"<name>": ["<email>", "<team key, if they act for an owner team>"]}}
```

`approvers` holds the only people who may approve. The key is the exact name that goes in the approval entry. The value lists every ID of that person: the email, and the key of each owner team they act for (at least one ID is required). The script uses the IDs to refuse an approver who is listed under an owner team in the batch, so a missing ID weakens that check. Keep this file where your agent cannot write to it.

The batch names teams and no people, so this check works by team only.

Spotlight items keep the `fix_by` date that spotlight-kev-prioritize set.

`exceptions.json` (kept by the VM lead): `{"<item_id>": {"risk_owner": "<name>", "end_date": "YYYY-MM-DD", "issue": "<key>"}}`. An exception stops the reopen for that item until the end date.
