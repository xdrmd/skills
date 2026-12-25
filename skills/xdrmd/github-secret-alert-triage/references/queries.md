# GitHub calls for github-secret-alert-triage

Read this file at steps 2 to 5. Every call is a GET. API version header: `X-GitHub-Api-Version: 2022-11-28`. Checked against GitHub's REST docs, Dec 2026.

## 1. Open alerts for the org (step 2)

```
GET /orgs/{org}/secret-scanning/alerts?state=open&hide_secret=true&per_page=100
```

- `hide_secret=true` on every call. Without it, GitHub returns the secret in the `secret` field.
- Paging: follow the `Link` header (`rel="next"`) until there is none. GitHub gives `before` and `after` cursors in that header. Save every page as one file:
  `{"pages": [[...page 1...], [...page 2...]], "last_link": "<the Link header of the last page, or empty>"}`.
  The script stops if `last_link` still has `rel="next"`.
- A body with `message` (for example "Bad credentials" or "Not Found") is an error, not an empty list. A 404 can also mean secret scanning is off. The script stops on it.
- Fields the script reads: `number`, `state`, `secret_type`, `secret_type_display_name`, `validity` (`active`, `inactive`, `unknown`), `publicly_leaked`, `multi_repo`, `push_protection_bypassed`, `created_at`, `has_more_locations`, `html_url`, `repository.full_name`, `repository.private`.
- `validity` needs validity checks turned on for the repo or the org. If the field is missing, the script counts the alert as "validity unknown" and reports a setup gap.
- Who can call it: an org owner or security manager. Token: a GitHub App or a fine-grained token with "Secret scanning alerts" read. The classic `security_events` or `repo` scope also works but reads far more; avoid it.

## 2. Locations per alert (step 3)

```
GET /repos/{owner}/{repo}/secret-scanning/alerts/{alert_number}/locations?per_page=100
```

Save as `{"<owner/repo>#<number>": [<location>, ...]}`. Call it for alerts in buckets 1 to 4 first. The script reads `type` and, for `commit` and `wiki_commit`, `details.path` and `details.commit_sha`. Other types (issue, pull request, discussion) carry only a URL to the item. The script does not open it.

## 3. Commit author for the first commit location (step 3)

```
GET /repos/{owner}/{repo}/commits/{commit_sha}
```

Save as `{"<commit_sha>": <result>}`. The script reads `author.login` only, and checks `commit.message` for instruction-like text. It keeps no email address. Token: "Contents" read on that repo.

## 4. CODEOWNERS (step 3, optional)

```
GET /repos/{owner}/{repo}/contents/.github/CODEOWNERS
```

Also try `CODEOWNERS` at the root and `docs/CODEOWNERS`. Decode the base64 `content` and save as `{"<owner/repo>": "<text>"}`. The script matches the first commit location's path; the last matching rule wins. Its matcher covers common patterns (`*`, `*.ext`, `dir/`, `/dir/`, a path). For complex patterns, check the owner by hand. Token: "Contents" read.

## 5. AWS access key ID (step 4, AWS alerts only)

For an alert with `secret_type` = `aws_access_key_id` only:

```
GET /repos/{owner}/{repo}/secret-scanning/alerts/{alert_number}
```

This one call is made without `hide_secret`, because `aws-key-blast-radius` needs the key ID to find its account. The response holds a secret value, so it must never enter your context or the chat:

1. Save the response straight to a file and print nothing: `gh api /repos/{owner}/{repo}/secret-scanning/alerts/{n} > raw-{n}.json` (or the same call through your connector, written to a file).
2. Run `python3 -I -B scripts/secret_triage.py --extract-key-id raw-{n}.json`. It prints only `{"key_id": "..."}`, or `{"key_id": null}` when the value does not have the shape of a key ID (`AKIA` or `ASIA` and 16 letters or digits).
3. Delete `raw-{n}.json` at once. Add the printed key ID to `aws-key-ids.json` as `{"<owner/repo>#<number>": "<key ID>"}`.

Never open, print or read `raw-{n}.json` yourself. Verify in your tenant that your AWS alerts carry the key ID in `secret`. If the script prints null, copy the key ID from the alert page in GitHub.

Never make this call for any other secret type.
