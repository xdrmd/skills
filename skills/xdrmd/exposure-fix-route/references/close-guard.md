# The close guard and exceptions

Read this at step 8. These are our rules. No vendor sets them.

- The skill never closes an issue. The owner closes it. The scanner decides whether the fix is real.
- Each re-check reads the source again. If the source shows the finding fixed, the skill comments "Verified fixed by the source on <date>" with the source result, and leaves the issue as the owner left it.
- If the issue is Done and the source still shows the finding open, the skill reopens the issue and comments with the source result. This needs the VM lead's approval of the re-check batch.
- A fix can sit in two issues, for example after a "no" and a corrected list. Then the re-check checks both issues. It reopens one at most: none while another issue that holds the fix is still open, else the one filed last. The verified comment goes to both.
- An issue whose status was not read is `no-data`: it is never treated as open or as Done.
- If the issue is still open and the source still shows the finding open, the skill does nothing. The due date is in the issue.
- A failed or empty re-check read is `no-data`: listed for the VM lead, never counted as fixed.
- An exception needs a risk owner and an end date, in the VM lead's `exceptions.json`. The asset owner team cannot be its own risk owner. An exception past its end date is back in scope. We keep exceptions in a file the VM lead owns, not in the issue text: anyone with access to the issue can write there.
- xpanse-new-service-review rechecks the services it filed from its own run log. The `record` step writes that log (`exposure_ticket_log`, schema `exposure-ticket-log/1`), so its "still active" list keeps working with the issues this skill opens.
