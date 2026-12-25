# Calls for sentinel-rule-tune-draft

Read this file at steps 2 and 5 to 7. Make only the calls that `tune_draft.py calls` prints, after the approval. Checked against vendor docs, Dec 2026, except where a line says "verify in your tenant".

## Read the rule file (step 2, read)

`GET /repos/{owner}/{repo}/contents/{path}` on the default branch. Decode the base64 `content` and save it as plain text (`rule-file.txt`). The script supports a YAML file with a `query: |` block (the Sentinel repositories format and most detection-as-code repos) and an ARM or JSON file with one `properties.query`. Any other form: change the file by hand.

## GitHub writes (step 5, after approval)

On the one detections repo, in this order:

1. `GET /repos/{owner}/{repo}`: read `default_branch`.
2. `GET /repos/{owner}/{repo}/git/ref/heads/{default_branch}`: read `object.sha`.
3. `POST /repos/{owner}/{repo}/git/refs` with `{"ref": "refs/heads/<branch from the batch>", "sha": "<base sha>"}`. If the branch exists (422), stop and report. Never write to the default branch.
4. `GET /repos/{owner}/{repo}/contents/{path}?ref=<branch>`: read the file's blob `sha`.
5. `PUT /repos/{owner}/{repo}/contents/{path}` with the batch's `commit_message`, `content_b64` as `content`, the blob `sha` and the `branch`. One file, one commit.
6. `POST /repos/{owner}/{repo}/pulls` with the batch's title and body, `head` = the branch, `base` = the default branch, and `"draft": true`.

Access: a GitHub App or fine-grained token on that one repo with "Contents" read and write, "Pull requests" read and write, and "Metadata" read. If branch protection or rulesets block the push, stop and report; never ask for a bypass.

Never call the merge endpoint, the ready-for-review mutation, or a review approval. The detection engineer does those.

## Slack (step 5, after approval)

`users.lookupByEmail` (`users:read`, `users:read.email`) for the pattern owner, `conversations.open` (`im:write`), then `chat.postMessage` (`chat:write`) with the batch text, as written. Record the owner's Slack user ID and the message `ts` in `state.json` with the PR number.

## The owner's answer (steps 6 and 7)

`conversations.history` (`im:history`) on the DM with `oldest` = the message `ts`. Save the messages as `replies.json` (a list of `{"user", "text"}`). The script reads only messages from the owner's user ID. The PR comment is `POST /repos/{owner}/{repo}/issues/{pr_number}/comments`, made only through `calls` after a new approval.

## Config (`tune-config.json`, in your own repo)

```json
{"approvers": {"<name>": ["<email>", "<Slack user ID>"]}}
```

`approvers` holds the only people who may approve. The key is the exact name that goes in the approval entry. The value lists every ID of that person: the email and the Slack user ID (at least one is required). The script uses the IDs to refuse an approver who is the pattern owner, so a missing ID weakens that check. Keep this file where your agent cannot write to it.
