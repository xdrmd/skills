# Calls for secret-rotate-request

Read this file at steps 4, 5 and 7. Make only the calls that `rotate_plan.py calls` prints, after the approval. Checked against vendor docs, Dec 2026, except where a line says "verify in your tenant".

## Jira Cloud REST v3 (writes, after approval)

- Duplicate check first: `POST /rest/api/3/search/jql` with `{"jql": "labels = \"<dedupe label>\"", "maxResults": 1, "fields": ["key"]}`. If it finds an issue, use its key and do not create another. Atlassian removed the older `/rest/api/3/search` from Jira Cloud, so use only `/search/jql`. Checked Dec 25, 2026: https://confluence.atlassian.com/jirakb/run-jql-search-query-using-jira-cloud-rest-api-1289424308.html.
- Create: `POST /rest/api/3/issue` with the body from the batch, as written. The description is in Atlassian Document Format. `duedate` must be on the create screen of the project; if Jira rejects it, remove only that field, create the issue, and say so in the report.
- Comment (re-check): `POST /rest/api/3/issue/{issueKey}/comment` with `{"body": <ADF from the batch>}`.
- Access: OAuth 2.0 scopes `read:jira-work` and `write:jira-work`, or an API token of a service user that can create issues only in the owner projects. The skill never transitions, closes or deletes an issue.

## Slack Web API (writes, after approval)

- `users.lookupByEmail` (`users:read`, `users:read.email`): the owner's Slack user ID from the work email in `owners.json`. If Slack cannot find it, put the owner on the unreachable list. Do not guess another person.
- `conversations.open` (`im:write`) with that user ID, then `chat.postMessage` (`chat:write`) to the DM with the batch text, as written. Record the message `ts` and the user ID in `state.json`.
- Re-check: `conversations.history` (`im:history`) on that DM with `oldest` = the message `ts`. Save only messages whose `user` is the owner's ID in `replies.json`. The script ignores any other user.

## Read-only re-check (step 7)

- AWS: `iam:ListAccessKeys --user-name <user>` in the owning account, with the read role from `aws-key-blast-radius`. `Inactive`, gone from the list, or `NoSuchEntity` for the user means the old key no longer works. Save as `keys-now.json`: `{"<account>/<user>": <result or error>}`.
- GitHub: `GET /repos/{owner}/{repo}/secret-scanning/alerts/{alert_number}?hide_secret=true` ("Secret scanning alerts" read). Save `validity` per alert in `alerts-now.json`: `{"<owner/repo>#<number>": <result>}`. Never call it without `hide_secret=true`.

## The state file

After the sends, write `state.json` yourself from the call results: `{"<item_id>": {"issue_key": "SEC-12", "owner": "<owner key>", "slack_user": "<Slack user ID>", "sent_at": "<time>"}}`. The next `plan` run reads it so it never opens a second issue for the same secret. Keep it in the work folder with the batch and the approval record. It holds no secret.

## The approval record (`approval.json`)

One file for each batch, written by the agent after the answer.

- A clear yes, exactly these three keys: `{"approver": "<name on the list>", "approved_at": "<now, ISO 8601 UTC>", "batch_sha256": "<batch_sha256>"}`.
- A "no", or a yes that is taken back, exactly these three keys, in place of any earlier yes: `{"denied_by": "<name>", "denied_at": "<now, ISO 8601 UTC>", "batch_sha256": "<batch_sha256>"}`.

The script stops on a "no", and on any record with a key that is unknown, missing or written twice. Never add a key such as `decision` or `note`. After a "no", never write a yes for the same batch: build a new one and ask again.

## The approvers in `rotate-config.json`

```json
{"approvers": {"<name>": ["<owner key>", "<email>", "<GitHub login>", "<Slack user ID>"]}}
```

`approvers` holds the only people who may approve. The key is the exact name that goes in the approval entry. The value lists every ID of that person: every owner key they appear under, the email, the GitHub login and the Slack user ID (at least one is required). The script uses the IDs to refuse an approver who is an owner in the batch, so a missing ID weakens that check. Keep this file where your agent cannot write to it.
