# Priority rubric

Read this in step 3 if a rank looks wrong, or before you change the SLA.

`kev_join.py` applies these rules in order. The rules are the same every run, so two analysts get the same queue from the same files.

## Which findings enter the queue

| Condition | In the queue |
|---|---|
| CVE is in the KEV feed, or Spotlight flags it as KEV | Yes |
| Not KEV, ExPRT rating CRITICAL | Yes, always P3 |
| Anything else, also a finding with no ExPRT rating | No. Leave it to the normal patch cycle. `summary.left_out` counts these findings, their CVEs and hosts, and how many have no rating |

## Tier

| Tier | Rule |
|---|---|
| P1 | KEV and at least one of: known ransomware use, host internet exposed, past the CISA due date |
| P2 | KEV, none of the P1 conditions |
| P3 | Not KEV, ExPRT rating CRITICAL |

Asset criticality `Critical` or `High` moves a KEV P2 to P1. It never moves an ExPRT-only item out of P3. In P3 it sorts high-criticality items first.

Falcon admins set asset criticality. The host cannot set it. Hostnames are not used for tiering, because anyone with admin rights on a host can rename it.

## Fix-by date

Fix by = the later of first seen (`created_timestamp`) and the KEV `dateAdded`, plus SLA days for the tier. For ExPRT-only items: first seen plus SLA days. When Spotlight marks a CVE as KEV and the feed copy has no entry, the clock starts at first seen and the item says so. A missing date never moves the clock forward from run to run. With no KEV date and no first seen, the item is due on the run day. `days_open` still counts from first seen, as context. Default SLA: P1 7 days, P2 14 days, P3 30 days. Change it with `--sla 5,10,30`.

CISA's due date (KEV `dueDate`) is a separate fact. Each item shows it beside the fix-by date in `date_line`. `--sla` changes the fix-by date only, never CISA's due date. An invalid or missing due date counts in `gaps.cisa_due_date_unknown`.

An item is overdue when its fix-by date is before today. The queue sorts by tier, then (in P3) high criticality first, then overdue first, then fix-by date.

`python3 -I -B scripts/kev_join.py --selftest` checks these rules on invented records. Run it after any change to the script.

## Why these rules

- Known exploitation is the strongest public signal. It goes first.
- Ransomware use, internet exposure and a passed due date each raise the chance that the CVE hits you next.
- ExPRT critical catches CVEs that CrowdStrike rates as likely to be exploited before CISA lists them.
- CVSS alone does not set the tier. A CVSS 9.8 that nobody exploits waits for the normal cycle.

## When to change the rubric

Real teams differ in one place: asset criticality. If your hosts have no criticality set in Falcon, the bump never fires. Set criticality on your crown-jewel host groups first. Do not lower the bar for P1 to make the list longer.
