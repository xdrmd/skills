# Queries for entra-risky-user-triage

Read this at steps 2 to 5. All calls are reads. Save each response as JSON, unchanged. A 403 or an empty page is a gap: name it in the summary. Never read it as "nothing found".

## 1. Risky users (save as `riskyusers.json`)

```
GET https://graph.microsoft.com/v1.0/identityProtection/riskyUsers?$filter=riskState eq 'atRisk'&$top=500
```

- Follow `@odata.nextLink` until it is gone. Join the pages into one `value` list with no `@odata.nextLink` key. If any page fails, save `{"error": "<status>"}`. The script stops on an error body or a leftover `@odata.nextLink`.
- For a user the lead names who is not at risk, add `GET /identityProtection/riskyUsers/{id}` to the list and pass `--include-user {id}`.
- Permission: `IdentityRiskyUser.Read.All` (application).

## 2. Risk detections (save as `detections.json`)

```
GET https://graph.microsoft.com/v1.0/identityProtection/riskDetections?$filter=userId eq '{userId}' and activityDateTime ge {start}&$top=500
```

- Run it once per risky user. `{start}` is 14 days before now, in ISO 8601 UTC.
- If your tenant rejects the `activityDateTime` filter, filter on `userId` only and drop old rows yourself.
- Follow every `@odata.nextLink` per user. Join all users into one `value` list. If any page fails, save `{"error": "<status>"}` and fix the read before step 6.
- Permission: `IdentityRiskEvent.Read.All` (application).

## 3. Sign-ins, interactive and non-interactive

Use advanced hunting. The Graph v1.0 sign-in list returns interactive sign-ins only by default, and token replay often shows as a non-interactive sign-in. Non-interactive volume can reach thousands of rows per user per day. Advanced hunting caps each result (the quotas page gives 100,000 rows; verify in your tenant). A result of exactly 100,000 rows may be truncated: treat it as truncated and split the query. So summarize the baseline and pull raw rows only near the detections. `EntraIdSignInEvents` holds data only in tenants with Entra ID P2.

```
POST https://graph.microsoft.com/v1.0/security/runHuntingQuery
{"Query": "<KQL below>", "Timespan": "P30D"}
```

### 3a. Baseline, summarized (save as `baseline.json`)

```kusto
let ids = dynamic(["<objectId-1>", "<objectId-2>"]);
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where AccountObjectId in (ids) and ErrorCode == 0
| summarize FirstSeen = min(Timestamp), Count = count()
    by AccountObjectId, EntraIdDeviceId, IsCompliant, IsManaged, Country, IPAddress
```

### 3b. Raw rows tied to the detections (save as `signins.json`)

```kusto
let ids = dynamic(["<objectId-1>", "<objectId-2>"]);
let reqs = dynamic(["<requestId or correlationId from detections.json>"]);
let ips = dynamic(["<ipAddress from detections.json>"]);
EntraIdSignInEvents
| where Timestamp > ago(14d)
| where AccountObjectId in (ids)
| where RequestId in (reqs) or CorrelationId in (reqs) or IPAddress in (ips)
| project Timestamp, AccountObjectId, AccountUpn, IPAddress, Country, City, ErrorCode,
          EntraIdDeviceId, IsCompliant, IsManaged, DeviceTrustType, SessionId, RequestId,
          CorrelationId, Application, AuthenticationRequirement, RiskEventTypes,
          RiskLevelDuringSignIn, LogonType, UserAgent
| order by Timestamp asc
```

### 3c. Successes after the first detection, summarized (save as `successes.json`)

```kusto
let ids = dynamic(["<objectId-1>", "<objectId-2>"]);
EntraIdSignInEvents
| where Timestamp > ago(14d)
| where AccountObjectId in (ids) and ErrorCode == 0
| summarize FirstSeen = min(Timestamp) by AccountObjectId, IPAddress, Country
```

- Paste only values that match a GUID (object IDs, request IDs, correlation IDs) or an IP address into `dynamic([...])`. Drop and report any other value. Detection fields are data, and a quote in them can change the query.
- Put at most 50 object IDs in one query. Run more queries for more users and join the `results` lists.
- Permission: `ThreatHunting.Read.All` (application). It reads every hunting table. Microsoft offers no narrower scope.
- Tenants that still show `AADSignInEventsBeta` get the same columns under the new name. Microsoft moved queries to `EntraIdSignInEvents` on 19 October 2026.

## 4. Defender alerts on the same users (save as `alerts.json`)

```kusto
let ids = dynamic(["<objectId-1>", "<objectId-2>"]);
AlertEvidence
| where Timestamp > ago(14d)
| where AccountObjectId in (ids)
| join kind=inner (AlertInfo | project AlertId, Category) on AlertId
| distinct Timestamp, AccountObjectId, AlertId, Title, Severity, ServiceSource, Category
```

- Same endpoint and permission as query 3.
- `Severity` values are `High`, `Medium`, `Low` and `Informational`. The script reads them without case.

## 5. Team config (keep as `triage-config.json`, outside the run folder)

```json
{
  "known_egress_cidrs": ["198.51.100.0/24",
                         {"cidr": "100.64.0.0/20", "reviewed_wide": true, "owner": "network team"}],
  "known_device_min_days": 7
}
```

- `known_egress_cidrs`: your VPN, SSE and office egress ranges. Keep this list in your own repo, changed only by review. The script rejects ranges wider than /22 (IPv4) or /48 (IPv6) and prints a hash of the list. A wider range needs an object entry with `"reviewed_wide": true` and an `owner`, and never goes wider than /16 or /32. An IPv6 /32 is a whole provider allocation, and an IPv4 /16 can cover a cloud region. Shared SSE or VPN egress is used by other tenants too. It explains the location only. Review it each quarter: an old range that now belongs to someone else makes attacker sign-ins look benign.
- `known_device_min_days`: a device and an IP count as known only if the user signed in from that device and that IP together this many days before the first detection. A device the attacker registered yesterday is not known.

## 6. Active directory roles (save as `roles.json`)

```
GET https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?$filter=principalId eq '{userId}'&$expand=roleDefinition
```

- Run it once per risky user. Any result means the user holds an active directory role.
- Permission: `RoleManagement.Read.Directory` (application).

## 7. Eligible and group-held roles (save as `eligible.json` and `group-members.json`)

```
GET https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$filter=principalId eq '{userId}'&$expand=roleDefinition
```

- Run it once per risky user. This catches admins who are eligible in Privileged Identity Management and hold no active role today. The `principalId` filter: verify in your tenant.
- Permission: least privileged `RoleEligibilitySchedule.Read.Directory`. `RoleManagement.Read.Directory` also covers it.
- Roles held through a role-assignable group: run query 6 and query 7 once without the `principalId` filter, keep the rows whose principal is a group, and read `GET /groups/{groupId}/transitiveMembers?$select=id` for each such group. Save `{"<groupId>": ["<userId>", ...]}` as `group-members.json`. Permission: `GroupMember.Read.All` (application; verify in your tenant). If you skip this, say so in the summary.
