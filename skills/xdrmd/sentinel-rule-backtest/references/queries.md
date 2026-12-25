# Queries for sentinel-rule-backtest

Read this file at steps 2 to 5. Every call is a read. Checked against Microsoft Learn, Dec 2026, except where a line says "verify in your tenant".

## 1. The current rule (step 2)

`GET https://management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroup}/providers/Microsoft.OperationalInsights/workspaces/{workspace}/providers/Microsoft.SecurityInsights/alertRules/{ruleId}?api-version=2025-09-01`, token scope `https://management.azure.com/.default`, role Microsoft Sentinel Reader. Save as `rule.json`. The script reads `name`, `kind` (only `Scheduled` rules), `properties.query`, `properties.queryFrequency`, `properties.queryPeriod`, `properties.displayName` and `properties.description`.

## 2. True-positive incidents of this rule, with their entities (step 3)

`POST https://api.loganalytics.azure.com/v1/workspaces/{workspaceId}/query`, token scope `https://api.loganalytics.io/.default`, body `{"query": "<KQL below>", "timespan": "P90D"}`. Put the rule GUID in place of `<rule-guid>`.

```kql
let rule = "<rule-guid>";
SecurityIncident
| where TimeGenerated > ago(90d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "Closed" and Classification == "TruePositive"
| where tostring(RelatedAnalyticRuleIds) has rule
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (
    SecurityAlert
    | where TimeGenerated > ago(90d)
    | summarize arg_max(TimeGenerated, Entities) by SystemAlertId
  ) on $left.AlertId == $right.SystemAlertId
| summarize Entities = make_list(Entities), CreatedTime = min(CreatedTime) by IncidentNumber
```

Save as `tp.json`. The script stops above 200 incidents: split the window. Entity values that hold anything but letters, digits and `._@:$ -` are dropped, so no value can change a query.

## 3. Table plan and retention (step 4)

The first `plan` run lists the tables the two queries read. For each one:

`GET https://management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroup}/providers/Microsoft.OperationalInsights/workspaces/{workspace}/tables/{tableName}?api-version=2022-10-01`, role Log Analytics Reader. Save all answers as `{"tables": {"<name>": <answer>}}` in `tables.json`. A 404 means the name is a `let`, a function or a watchlist; save the error body and the script notes it.

- A table on the **Basic** or **Auxiliary** plan stops the run: "cannot backtest: table plan". Queries on those plans bill per data scanned and cover a shorter window. Verify the current plan rules in your tenant.
- Retention below 90 days cuts the window to the retention, and the result says so.

## 4. The counts and the replays (step 5)

`plan.json` holds every query to run, each with `save_as` and `timespan`. Run each with the query API (same endpoint, body `{"query": ..., "timespan": ...}`) exactly as written, and save each answer under its `save_as` name in one folder.

- Run `queries.full.old` and `queries.full.new` first. If one times out or returns an error, run its `queries.per_day` entries instead (`counts-<side>-day-<date>.json`).
- Run `old` and `new` for every entry in `tp_checks`.
- Query API limits (Azure Monitor service limits): 500,000 records and about 100 MB per query, 10 minutes running time, 200 requests per 30 seconds per user. Pace the per-day queries.
- Never save any query in the workspace, and never run a query that is not in `plan.json`.
