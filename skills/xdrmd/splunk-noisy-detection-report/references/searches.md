# Searches for splunk-noisy-detection-report

Read this file at step 2. `scripts/noisy_detections.py plan` prints both searches with the times filled in. Run them from `plan.json`, word for word. Checked against Splunk's pages, Dec 2026.

## The shared first part

```spl
search `get_notable_index` earliest=<from> latest=<to>
| eval `get_event_id_meval`, rule_id=event_id
| `get_current_status`
| eval temp_time=time()+86400
| lookup update=true event_time_field=temp_time incident_review_lookup rule_id OUTPUT disposition AS new_disposition
| eval disposition=new_disposition
| `get_notable_disposition`
| eval state=case(status_end="true","closed",isnotnull(status_end),"open",true(),"unknown")
| eval reason=if(isnull(new_disposition) OR new_disposition="","none",new_disposition)
| fillnull value="none" disposition_label
```

## Search 1, `reasons`: how many findings have which reason

```spl
| stats count min(_time) AS oldest max(_time) AS newest BY state reason disposition_label
| eval read_name="reasons", read_from=<from>, read_to=<to>
```

It is the test in step 2, it shows what each reason is called in your Splunk, and its sum shows if every detection came in with search 2.

## Search 2, `detections`: one row for each detection

```spl
| eval kind=case(reason="none" OR lower(disposition_label)="undetermined","none",reason="disposition:1","true_positive",reason="disposition:2","benign",reason="disposition:3","wrong_logic",reason="disposition:4","wrong_data",true(),"other")
| eval closed=if(state="closed",1,0), state_unknown=if(state="unknown",1,0), all_true_positive=if(kind="true_positive",1,0), all_benign=if(kind="benign",1,0), all_wrong_logic=if(kind="wrong_logic",1,0), all_wrong_data=if(kind="wrong_data",1,0), all_other=if(kind="other",1,0), closed_true_positive=if(state="closed" AND kind="true_positive",1,0), closed_benign=if(state="closed" AND kind="benign",1,0), closed_wrong_logic=if(state="closed" AND kind="wrong_logic",1,0), closed_wrong_data=if(state="closed" AND kind="wrong_data",1,0), closed_other=if(state="closed" AND kind="other",1,0), closed_none=if(state="closed" AND kind="none",1,0)
| stats count AS findings sum(closed) AS closed sum(state_unknown) AS state_unknown sum(all_true_positive) AS all_true_positive sum(all_benign) AS all_benign sum(all_wrong_logic) AS all_wrong_logic sum(all_wrong_data) AS all_wrong_data sum(all_other) AS all_other sum(closed_true_positive) AS closed_true_positive sum(closed_benign) AS closed_benign sum(closed_wrong_logic) AS closed_wrong_logic sum(closed_wrong_data) AS closed_wrong_data sum(closed_other) AS closed_other sum(closed_none) AS closed_none BY source
| eval noise=closed_benign+closed_wrong_logic+closed_wrong_data
| sort 0 -noise -findings source
| eval read_name="detections", read_from=<from>, read_to=<to>
```

The columns that begin with `all_` count findings in every status, the ones with `closed_` only those in an end status. The script compares both with search 1, reason by reason.

## Where the parts come from

| Part | Source |
|---|---|
| `get_notable_index`, `get_event_id_meval`, `incident_review_lookup` with `temp_time`, `get_notable_disposition`, the four IDs with their meaning, counting by `source` | The searches and titles of the disposition panels of the [SOC operations dashboard](https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.9/analytics/soc-operations-dashboard) |
| `get_current_status` and `status_end="true"` | The panel "Findings in end state by time" on the same page |
| "Undetermined" means that nobody set a reason. A team can add reasons | [Dispositions](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/investigations/configure-dispositions-for-findings-in-splunk-enterprise-security) |
| `eval`, `lookup`, `fillnull`, `stats` and `sort` only read | They change the result of the search and store nothing |

Splunk uses the status part and the reason part in two panels. This skill uses them in one search. Verify the counts once in your Splunk: compare one detection with the analyst queue, filtered by that detection and the same days.

Not confirmed on a Splunk page:

- **A finding that nobody touched.** The search gives it the state "unknown" when `status_end` is empty, and the script counts it as not closed. This rests on an older public copy of these macros. If no finding at all has a status, the script says that the role may lack the right to read the review data.
- **Your end statuses.** An admin sets which statuses are end statuses. If your team finishes in another one, such as "Resolved" in some setups, those findings are "open" here. The script names them when they carry a false or benign reason.
- **A renamed reason.** Splunk's pages do not say if the four default labels can be changed. The script says when a label differs from Splunk's own words.

## Limits of the tool

| Version of the MCP Server app | Limit | What to do |
|---|---|---|
| 1.3 | A search may fail after 1 minute, or with more than 1,000 rows in the answer | More parts for the time. Each detection takes one row |
| 2.2 | 10,000 rows by default, and an admin can change it. Splunk's own cap (`maxresultrows`, 50,000 by default) can cut an answer that then still looks complete | The script compares the sums of the two searches and names what is missing |

Sources: [tools, 1.3](https://help.splunk.com/en/splunk-enterprise/mcp-server-for-splunk-platform/1.3/mcp-server-tools), [release notes](https://help.splunk.com/en/splunk-cloud-platform/mcp-server-for-splunk-platform/2.2/release-notes/mcp-server-release-notes), [long searches](https://help.splunk.com/en/splunk-enterprise/mcp-server-for-splunk-platform/2.2/use-and-manage-mcp-server-tools/run-long-running-searches-with-splunk-mcp-server).

## The answer that the script reads

`result.structuredContent` with `results` (a list of rows), `truncated` and `total_rows`, or the same object as text in `result.content`. The object without its envelope works too. Splunk does not document this form: it comes from [an answer that a user posted](https://community.splunk.com/t5/All-Apps-and-Add-ons/Splunk-MCP-Server-returns-fabricated-hallucinated-data-with/m-p/759016). If your version answers in another form, save `{"results": [the rows, word for word], "truncated": <true or false>, "total_rows": <number>, "messages": [{"type": "<as shown>", "text": "<word for word>"}]}`.

Beside an empty list, an error or a text that the script does not know makes that read a failed one. Beside rows, it keeps the rows and names the gap. A plain count or "0 errors" is no gap. A `WARN` message is a gap.

## When the first search is refused

| Error | Who fixes it, and how |
|---|---|
| A command is not allowed | The admin. From version 1.3 of the app, the admin can add commands to its list. The searches need `lookup`, `fillnull` and the macros above |
| A macro or lookup is not found | The admin. The role needs read access to the Enterprise Security objects named above, also from outside that app |
| No permission for the index | The admin gives this role search access to the findings, and nothing wider |

If the admin does not want that, stop here and use the dashboard panels.
