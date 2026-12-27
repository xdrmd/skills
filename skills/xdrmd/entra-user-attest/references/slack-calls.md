# Slack calls and files for entra-user-attest

Read this at steps 2, 4 and 6. Every call uses the bot token from the agent's configured Slack connector or environment. Never ask the user to paste a token. Save each response as JSON, unchanged.

## 1. Look up each user (step 2, read)

```
GET https://slack.com/api/users.lookupByEmail?email={email}
```

- Scopes: `users:read` and `users:read.email` (bot token). Checked on the Slack method page, Dec 2026.
- Run it once for each email in `lookups_needed`. Save all responses in one file, `lookups.json`, keyed by the email: `{"user-01@example.invalid": {"ok": true, "user": {...}}, ...}`.
- `users_not_found` puts the user on the unreachable list. `missing_scope`, `invalid_auth`, `not_authed`, `token_revoked`, `token_expired`, `account_inactive`, `ratelimited` or `no_permission` stop the script: fix the read and run again.

## 2. Send each approved message (step 4, write, only after approval)

For each entry in `released_calls`, in order:

```
POST https://slack.com/api/conversations.open      {"users": "<slack_user>"}
POST https://slack.com/api/chat.postMessage        {"channel": "<channel.id from conversations.open>", "text": "<text>", "unfurl_links": false, "unfurl_media": false}
```

- Scopes: `im:write` for `conversations.open`, `chat:write` for `chat.postMessage`. Verify in your tenant: these are the scopes Slack lists on each method page.
- Send the `text` exactly as it is in the batch. Do not add a link, a button or a mention.
- After each send, append one line to `action-log.json`:
  `{"event": "sent", "item_id": "<item_id>", "batch_sha256": "<batch_sha256>", "channel": "<channel.id>", "ts": "<message ts>", "sent_at": "<now, ISO 8601 UTC>"}`
- If a call fails, log nothing for that user and go on. The user stays "not-sent" and the summary lists them.

## 3. Read the answers (step 6, read)

```
GET https://slack.com/api/conversations.replies?channel={channel}&ts={ts}&limit=15
GET https://slack.com/api/conversations.history?channel={channel}&oldest={ts}&limit=15   (optional)
```

- Scope: `im:history` (bot token). Checked on the Slack method page for `conversations.replies`, Dec 2026.
- Rate limit: Slack moved non-Marketplace apps created or installed after May 29, 2025 to 1 request per minute and 15 messages per call for these two methods. Internal apps (a custom app in your own workspace) keep the higher tier. Checked on the Slack method page, Dec 2026. With many users, run this step on internal apps only, or wait between calls.
- Follow `response_metadata.next_cursor` until `has_more` is false. Join the pages into one response. The script treats an unfinished read as "not-read", never as "no answer".
- `replies.json`: `{"<channel>:<ts>": <conversations.replies response>, ...}`. `history.json` (optional, for users who answer outside the thread): `{"<channel>": <conversations.history response>, ...}`.

## 4. The approval line and the denial line

When the SOC lead on duty gives a clear yes to the batch, append to `action-log.json`:

`{"event": "approval", "batch_sha256": "<batch_sha256>", "approver": "<their name>", "approved_at": "<now, ISO 8601 UTC>"}`

When the SOC lead says "no", refuses a call at your agent's own approval prompt, or takes a yes back, append at once:

`{"event": "denial", "batch_sha256": "<batch_sha256>", "denied_by": "<their name>", "denied_at": "<now, ISO 8601 UTC>"}`

Write exactly these keys, each as text. Never add a key such as `decision` or `note`. The time holds seconds and `Z` (or an offset such as `+02:00`): with no zone, a "no" could read as older than it is. The log holds only approval, denial and sent lines: the script stops on any other line, on a key written twice, on an approval or a denial with an unknown or missing key, and on a sent line without `item_id` and `batch_sha256` as text. To correct such a line, show it to the SOC lead and change only its keys or its time, to what was said. Never delete a line. A denial stops everything not sent yet from that batch, also if a yes comes before or after it. Copy the `batch_sha256` exactly: a denial that names another batch and is newer than this one also stops it.

The approval covers that exact `batch_sha256`. Any change to the batch makes a new hash and needs a new approval.

## 5. Config (`attest-config.json`, in your own repo, outside the run folder)

```json
{
  "sender_name": "the security team",
  "answer_window_working_hours": 4,
  "working_hours": {"start_hour": 9, "end_hour": 18, "days": [0, 1, 2, 3, 4], "utc_offset_minutes": 0},
  "approvers": {"<name>": ["<Entra object ID>", "<UPN>", "<email>", "<Slack user ID>"]}
}
```

`approvers` holds the only people who may approve. The key is the exact name that goes in the approval entry. The value lists every ID of that person: the Entra object ID (required), the UPN, the email and the Slack user ID. The script uses the IDs to refuse an approver who is a user in the batch, so a missing ID weakens that check. Keep this file where your agent cannot write to it.

`upn-map.json` is optional: `{"user-01@example.invalid": "first.last@example.invalid"}` for users whose UPN is not their Slack email.
