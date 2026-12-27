# Queries for sentinel-noisy-rule-report

Read this file at steps 2 to 4. Every call is a read. Checked against Microsoft Learn, Dec 2026, except where a line says "verify in your tenant".

## 1. Incidents, latest row per incident (step 2)

`POST https://api.loganalytics.azure.com/v1/workspaces/{workspaceId}/query`, token scope `https://api.loganalytics.azure.com/.default`, body `{"query": "<KQL below>", "timespan": "P90D"}`.

```kql
SecurityIncident
| where TimeGenerated > ago(90d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where CreatedTime > ago(90d)
| project TimeGenerated, IncidentNumber, Title, Status, Classification, ClassificationReason,
          ClassificationComment, CreatedTime, ClosedTime, LastModifiedTime, RelatedAnalyticRuleIds, ProviderName
```

- `SecurityIncident` keeps a row for every update of an incident. `arg_max` keeps the latest. The script does it again, so a raw pull also counts each incident once.
- Save the whole response as `incidents.json`. A body with `error` (including `PartialError`) is not a result: the script stops.
- Query API limits (Azure Monitor service limits): 500,000 records and about 100 MB per query, 10 minutes running time, 200 requests per 30 seconds per user. If the result reaches 500,000 rows, run the query in 30-day parts and save a list of the responses. The script accepts a list.
- After a workspace moves to the Defender portal, `SecurityIncident` has no `Description` field and `ProviderName` reads "Microsoft XDR". The query does not use `Description`. Verify in your tenant that the table still fills: if this query returns 0 rows while the portal shows incidents, use section 3.

## 2. Rule names and origin (step 3)

`GET https://management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroup}/providers/Microsoft.OperationalInsights/workspaces/{workspace}/providers/Microsoft.SecurityInsights/alertRules?api-version=2025-09-01`, token scope `https://management.azure.com/.default`.

Follow `nextLink` until it is gone, and save all `value` entries as one `{"value": [...]}` in `rules.json`. The script stops if `nextLink` is still set. It reads `name` (the rule GUID), `kind`, `properties.displayName`, `properties.description`, `properties.enabled` and `properties.alertRuleTemplateName`. A rule with a template name, or of kind Fusion, Microsoft Security incident creation, ML behavior analytics or Threat Intelligence, shows as vendor-built.

## 3. Fallback: incidents from Microsoft Graph (step 2, only when section 1 is empty)

`GET https://graph.microsoft.com/v1.0/security/incidents?$expand=alerts&$filter=createdDateTime ge <90 days ago, ISO 8601>`, application permission `SecurityIncident.Read.All`. Follow `@odata.nextLink`, then save one `{"value": [...]}` as `graph-incidents.json`.

- The script maps `classification` (`falsePositive`, `informationalExpectedActivity`, `truePositive`, `unknown`) to the Sentinel values, uses `determination` as the reason and `resolved` as closed.
- It uses each alert's `detectorId` as the rule key. Microsoft does not document that `detectorId` equals the analytic rule ID. Verify in your tenant before you tune a rule from this list. The report says which path it used.
