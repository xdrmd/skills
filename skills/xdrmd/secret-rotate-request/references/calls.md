# Calls for secret-rotate-request

Read this file at steps 4, 5 and 7. Make only the calls that `rotate_plan.py calls` prints, after the approval. Checked against vendor docs, Dec 2026, except where a line says "verify in your tenant".

## Jira Cloud REST v3 (writes, after approval)

- A secret whose issue key is in `state.json` gets a comment from the batch, with no search and no create. For the others, duplicate check first: `POST /rest/api/3/search/jql` with `{"jql": "labels = \"<dedupe label>\"", "maxResults": 1, "fields": ["key"]}`. If it finds an issue, use its key and do not create another. Atlassian removed the older `/rest/api/3/search` from Jira Cloud, so use only `/search/jql`. Checked Dec 25, 2026: https://confluence.atlassian.com/jirakb/run-jql-search-query-using-jira-cloud-rest-api-1289424308.html.
- Create: `POST /rest/api/3/issue` with the body from the batch, as written. The description is in Atlassian Document Format. `duedate` must be on the create screen of the project; if Jira rejects it, remove only that field, create the issue, and say so in the report.
- Comment (re-check, and a new date on a known issue): `POST /rest/api/3/issue/{issueKey}/comment` with `{"body": <ADF from the batch>}`.
- Access: OAuth 2.0 scopes `read:jira-work` and `write:jira-work`, or an API token of a service user that can create issues only in the owner projects. The skill never transitions, closes or deletes an issue.

## Slack Web API (writes, after approval)

- `users.lookupByEmail` (`users:read`, `users:read.email`): the owner's Slack user ID from the work email in `owners.json`. If Slack cannot find it, put the owner on the unreachable list, skip their two calls and go on with the next owner. Do not guess another person.
- `conversations.open` (`im:write`) with that user ID, then `chat.postMessage` (`chat:write`) to the DM with the batch text, as written. Record the message `ts` as `sent_at` and the user ID as `slack_user` in `state.json`.
- Re-check: `conversations.history` (`im:history`) on that DM with `oldest` = `sent_at` (the message `ts`; turn an older ISO time into epoch seconds first). Save only messages whose `user` is the owner's ID in `replies.json`. The script ignores any other user.

## Read-only re-check (step 7)

Read every secret under `items` and `unowned` in `batch.json`, also when its owner was never told. One that you do not read shows as `unknown`.

- AWS: `aws iam list-access-keys --user-name "<user>"` (`iam:ListAccessKeys`) in the owning account, with the read role from `aws-key-blast-radius`. `<user>` is `aws_full_for_security_lead.user` of that secret. If it is empty, or holds anything but letters, digits and `_+=,.@-`, make no call and save nothing: the security lead checks that key by hand. Save the whole answer, all pages, as `keys-now.json`: `{"<account>/<user>": <result or error>}`, with the same full name. `Inactive`, `Expired` or gone from a full list means the old key no longer works. `NoSuchEntity` means deleted or renamed, so it proves nothing alone.
- GitHub, for every secret, AWS keys too: `GET /repos/{owner}/{repo}/secret-scanning/alerts/{alert_number}?hide_secret=true` ("Secret scanning alerts" read). Save `validity` per alert in `alerts-now.json`: `{"<owner/repo>#<number>": <result>}`. When the batch shows a repo as `[flagged]`, take repo and number from its `alert_ref`. Never call it without `hide_secret=true`.

## The state file

After the calls, write `state.json` yourself from the call results, one entry for each secret with an open issue: `{"<item_id>": {"issue_key": "SEC-12", "owner": "<owner key>", "due": "<due date in this batch, YYYY-MM-DD>", "slack_user": "<Slack user ID>", "sent_at": "<ts of the message>"}}`. `sent_at` is the `ts` from `chat.postMessage`, such as `1766221800.123456`. An ISO 8601 UTC time such as `2026-12-20T09:10:00Z` counts too. Leave out `slack_user` and `sent_at` when the owner's message did not go out. The next `plan` run skips only a secret with a `slack_user` and a `sent_at`. It holds the others again: the known issue gets a comment, and the owner gets the message. Then set `due` to the new date and add `slack_user` and `sent_at` to that entry. Never remove an entry from an earlier run, and never write a `sent_at` that you do not know. Keep it in the work folder with the batch and the approval record. It holds no secret.

## The approval record (`approval.json`)

One file for each batch, written by the agent after the answer.

- A clear yes, exactly these three keys: `{"approver": "<name on the list>", "approved_at": "<now, ISO 8601 UTC, ending in Z>", "batch_sha256": "<batch_sha256>"}`.
- A "no", a refusal at your agent's own approval prompt, or a yes that is taken back, exactly these three keys, in place of any earlier yes: `{"denied_by": "<name>", "denied_at": "<now, ISO 8601 UTC>", "batch_sha256": "<batch_sha256>"}`.

The script stops on a "no", and on any record with a key that is unknown, missing or written twice. Never add a key such as `decision` or `note`. After a "no", never write a yes for the same batch: build a new one and ask again.

## The approvers in `rotate-config.json`

```json
{"approvers": {"<name>": ["<owner key>", "<email>", "<GitHub login>", "<Slack user ID>"]}}
```

`approvers` holds the only people who may approve. The key is the exact name that goes in the approval entry. The value lists every ID of that person: every owner key they appear under, the email, the GitHub login and the Slack user ID (at least one is required). The script uses the IDs to refuse an approver who is an owner in the batch, so a missing ID weakens that check. Keep this file where your agent cannot write to it.
