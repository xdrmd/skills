# Slack calls and files for dlp-user-attest

Read this at steps 2, 4, 6 and 8. Every call uses the bot token of your team's own security app in Slack, from the agent's configured connector or environment. Never ask the user to paste a token. This skill holds no Microsoft Graph token. Checked against Slack's method pages, Dec 2026, except where a line says "verify in your tenant".

## 1. Look up each person (step 2, read)

`GET https://slack.com/api/users.lookupByEmail?email={email}` with `users:read` and `users:read.email`. Save every response in `lookups.json`, keyed by the email. Save the whole answer: the script compares `profile.email` with the address that was asked for, and needs `deleted`, `is_bot`, `is_restricted` and `is_ultra_restricted` to be false. `users_not_found`, another email or a guest puts the person on the unreachable list. `missing_scope`, `invalid_auth`, `not_authed`, `token_revoked`, `token_expired`, `account_inactive`, `ratelimited` or `no_permission` stop the build: fix the read.

## 2. The approval (step 3)

One file for each batch, written after the answer.

- A clear yes, exactly these three keys: `{"approver": "<their work email>", "approved_at": "<now, ISO 8601 UTC>", "batch_sha256": "<from the batch>"}`.
- A "no", or a yes that is taken back, exactly these three keys, in place of any earlier yes: `{"denied_by": "<their work email>", "denied_at": "<now, ISO 8601 UTC>", "batch_sha256": "<from the batch>"}`.

The script stops on a "no", and on any record with a key that is unknown, missing or written twice. Never add a key such as `decision` or `note`. After a "no", never write a yes for the same batch: build a new one and ask again.

The approver is the analyst's exact work email from the config's `approvers` list (section 7), and it must not be a person named in the batch (`batch.people`) under any of their addresses: an analyst with their own alert in the batch asks another analyst (separation of duties). The approval covers that exact hash. Any change makes a new hash and needs a new approval, and so does every new build. The approval lasts 60 minutes. After that `calls` prints nothing: ask again.

## 3. Send (step 4, write, only the calls that `dlp_attest.py calls` prints)

`POST https://slack.com/api/conversations.open` (`im:write`) with the person's Slack ID, then `POST https://slack.com/api/chat.postMessage` (`chat:write`) with the batch text as it is, `unfurl_links: false` and `unfurl_media: false`. Add no link, button or mention. After each send, add one entry to `sent.json` (a list that starts as `[]`), as the call's `then_record` shows it: `{"user": "<email>", "channel": "<DM id>", "ts": "<message ts>", "batch_sha256": "<hash>", "item_ids": ["<item>"]}`. `ts` is Slack's own time of the message, copied as text. If a call fails, add nothing for that person; the summary lists them as not sent.

## 4. Read the answers (step 6, read)

People answer in the thread or straight in the chat, so read both for each message in `sent.json`:

- The thread: `GET https://slack.com/api/conversations.replies?channel={channel}&ts={ts}` (`im:history`).
- The chat: `GET https://slack.com/api/conversations.history?channel={channel}&oldest={ts}&inclusive=true` (`im:history`). Replies in a thread do not show here.

For each, follow `response_metadata.next_cursor` until `has_more` is false. Join the pages into one answer: all `messages`, with `ok: true`, `has_more: false` and no cursor. If a page fails, save its error body as it is. Save `replies.json`:

```json
{"<channel>:<ts>": {"read_at": "<ISO 8601 UTC, when you made these two reads>",
                    "thread": {"ok": true, "has_more": false, "messages": []},
                    "history": {"ok": true, "has_more": false, "messages": []}}}
```

Your own question is in both answers. An answer without it, an error, an empty body or an open cursor is "not-read", never silence. Slack lowered the rate limit for these two methods for apps that are not internal to your workspace (1 request per minute since 2025); verify in your tenant which tier your app has, and pace the reads. The script uses only messages from the person's own Slack ID, sent after the question. It reads every message in the question's thread, and in the chat every message up to the next one that is not from the person. A chat message after that may answer another question, so the reply is `unclear`. Only the two exact forms from the message count as an answer.

## 5. The analyst's comment (step 7, the analyst's own step)

`collect` writes `analyst_comments`: for each alert, the person's words, labelled "Answer from the user, not checked". The analyst posts them on the alert with their own app in Defender XDR (`POST /security/alerts_v2/{id}/comments`, which needs `SecurityAlert.ReadWrite.All`, the same right that closes an alert). That app is not this skill's. The analyst alone sets status and classification.

## 6. Tell the manager (step 8, write, only after a second approval)

`collect` builds `manager_batch`: one message per manager, naming only the person and the state (no answer, or says it was not them), with no data detail. Show it to the analyst and ask once. On a yes, write a new `approval.json` for `manager_batch.batch_sha256`, save `manager_batch` as `manager-batch.json`, and run `calls --batch manager-batch.json --approval approval.json --config dlp-attest-config.json --sent managers-sent.json` (starts as `[]`). It adds `users.lookupByEmail` for each manager. Go on only if the account passes the same test as in section 1 (`go_on_only_if`); otherwise tell the analyst. No answer: nothing changes. A "no" is saved as in section 2. A manager is never told about their own alert.

## 7. Config (`dlp-attest-config.json`, in your own repo)

```json
{"sender_name": "the security team", "answer_window_hours": 24, "replies_tested": true,
 "approvers": {"Analyst One": {"email": "analyst-1@example.com", "login": "analyst-1.admin@example.com",
                               "other_addresses": ["a.one@example.com"]}}}
```

`replies_tested` is true only after a test message from the app was answered in Slack and that answer was read. `approvers` is the list of people who may approve, kept by the data security lead. Each entry is one person with their work email, their login name and every other address they use, so that a person named in an alert cannot approve under another address. The script stops when the list is missing, when an entry has no email or login name, or when two entries share an address.

## 8. What HR or legal agrees to (before the first batch)

Show them both messages. The parts in `<...>` change with each alert.

To the person:

```
Automated message from <sender name>. Our data loss prevention system flagged <n> items from your account:
• <date>: <sensitive type> (<count> items) to <destination>, policy <policy name>
Was this part of your work? Reply here with one line that starts with "reason:", for example "reason: monthly payroll file for our processor".
If you did not do this, reply only "not me".
Your one answer counts for all of these items. If they differ, tell us which is which. Your answer goes to the security analyst. It does not close anything. Do not paste any of the data here. We will never ask for a password or a code.
Please answer within <hours> hours.
```

To the manager, after a "not me" or no answer, and only after a second yes from the analyst:

```
Automated message from <sender name>. A data loss prevention alert for someone who reports to you needs a decision:
• <person's email>: no answer in the time asked
The security analyst handles the alert. Please contact them; do not reply with any data here.
```

For a "not me", the line ends with "says it was not them".

Tell them these five facts:

1. The person's reply is saved word for word, and the analyst can post it on the alert.
2. No answer counts as a reason to tell the manager. The message to the person does not say so.
3. A person with an alert in `likely-exposure` gets no message. The analyst decides who talks to them.
4. `sent.json` and the output of step 7 stay with the case. Agree how long you keep them.
5. The messages are in English, and the script reads only the two exact forms, "reason: ..." and "not me".

Ask them one question: "May we send these two messages to employees, and does anyone else have to agree first, such as a works council or the privacy lead?" Anything but a clear yes means no message goes out. If they want other words, change the text in `scripts/dlp_attest.py`, run its self-test, and show them the new text.
