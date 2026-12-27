# Graph reads for entra-agent-identity-review

Read this at steps 2 to 4. Every call is a read with an application token from the agent's configured connector or environment. Save each response as JSON, unchanged. Follow `@odata.nextLink` until it is gone and join the pages into one `value` list. If a page fails, save `{"error": "<status>"}`: the script stops on an error body or a leftover `@odata.nextLink` (except the two optional reads below).

## 1. App registrations (save as `apps.json`)

```
GET https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials,requiredResourceAccess&$top=999
```

Permission: `Application.Read.All`. Graph returns credential metadata only (`keyId`, `startDateTime`, `endDateTime`, `displayName`). It never returns a full secret on this read. Each secret also has `hint`, "the first three characters of the password" ([Microsoft](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential?view=graph-rest-1.0)), so `apps.json` and `sps.json` can hold it. The scripts never print it. Keep both files out of a shared repo and delete them when the review is closed.

Limit: Microsoft allows 150 requests a minute per tenant when `keyCredentials` is in `$select`. On a 429, wait for the time in `Retry-After`, then go on with the same page. Source: https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0.

## 2. Service principals (save as `sps.json`)

```
GET https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,accountEnabled,tags,createdDateTime,passwordCredentials,keyCredentials,appRoles,verifiedPublisher&$top=100
```

Page size: 100 is the default and the maximum for this list, so follow `@odata.nextLink` on every page until it is gone. Checked Dec 24, 2026: https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0. The app registrations in section 1 allow 999.

Permission: `Application.Read.All`. `appRoles` lets the script turn an app role ID into a permission name, for example `Directory.ReadWrite.All`. `verifiedPublisher` holds "the verified publisher of the application" and is needed for the outside AI apps ([Microsoft](https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0)).

## 3. Agent identities (optional, save as `agents.json`)

```
GET https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$top=100
```

Permission: `AgentIdentity.Read.All`. Checked on Microsoft Learn, Dec 2026: the list is in the v1.0 reference and returns only agent identity objects, at most 100 per page. If your tenant has no Entra Agent ID, or you do not grant this permission, leave the file out. The script then marks an app as an agent only when your config lists it, and labels it "tagged by your config". It never guesses that an app is an AI agent. Many agents run on an ordinary app registration and are not in this list, so ask the IAM lead which apps those are and put them in the config (section 9), also when this read returns agents.

The documented agent identity has no `appId` and no owner tenant ([Microsoft](https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0)). The script then says "last sign-in unknown" for it, because the sign-in report is keyed by `appId`. Its credentials sit on the agent identity blueprint, so the blueprint app is where old secrets show. `agentIdentityBlueprintId` is the application ID of that blueprint. Both scripts read this file: `review.py` uses the ID to say what the blueprint holds, and `ai_app_access.py` to say whose blueprint it is.

## 4. Owners (save as `owners.json`)

```
GET https://graph.microsoft.com/v1.0/applications/{id}/owners?$select=id
GET https://graph.microsoft.com/v1.0/servicePrincipals/{id}/owners?$select=id
```

- Run both for every object in steps 1 to 3, app registrations with no service principal included. Save `{"<object id>": <response>, ...}`.
- `$select=id` keeps names, phone numbers and job titles of owners out of the file. Microsoft documents `$select` on both lists ([applications](https://learn.microsoft.com/en-us/graph/api/application-list-owners?view=graph-rest-1.0), [service principals](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-owners?view=graph-rest-1.0)). Each row must still carry `@odata.type`, which says whether the owner is a user or an app. If a row comes back without it, or the call returns a 400, read that object's owners again without `$select`.
- An owner can be a user, an app, an agent identity or a blueprint. The script looks up the last three in `sps.json` and `agents.json`. An owner it can't confirm costs one line in `not_checked`, and the rest of the report stays.
- Permission: `Application.Read.All`. Checked on Microsoft Learn, Dec 2026. Section 5 reads the user.

## 5. Owner users (save as `users.json`)

```
GET https://graph.microsoft.com/v1.0/users/{id}?$select=id,userPrincipalName,accountEnabled
```

Permission: `User.Read.All`. A 404 means the user is gone: save `{"error": "404"}` for that ID. The script counts it as a gone owner. Any other failed read stops the script: a 403 does not show that a person left. A user who is still there and blocked comes back with `accountEnabled` false.

For the outside AI apps, read the users under `look_up_users` the same way and add them to this file.

## 6. Application permissions granted (save as `assignments.json`)

```
GET https://graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignments
```

Run it for every service principal. Save `{"<service principal id>": <response>, ...}`. Permission: `Application.Read.All`. Checked on Microsoft Learn, Dec 2026.

## 7. Delegated grants (optional, save as `grants.json`)

```
GET https://graph.microsoft.com/v1.0/oauth2PermissionGrants
```

Permission: `Directory.Read.All`. Checked on Microsoft Learn, Dec 2026: Microsoft lists `Directory.Read.All` as the least-privileged application permission for this list and for `servicePrincipals/{id}/oauth2PermissionGrants`. That permission reads most of the directory. Grant it only if the IAM lead wants delegated grants in the review. Without the file, the summary says "delegated grants not read" and the outside AI apps are not checked.

One row is one grant. `consentType` is `AllPrincipals` (an admin allowed all users) or `Principal` (one user, in `principalId`). `scope` holds the permission names with spaces between them, up to 3,850 characters. A grant has no date, so the list can't say when someone allowed it: the audit log can ([Microsoft](https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0)). Grants made or removed minutes ago may not show yet.

## 8. Last sign-in per app (optional, save as `signins.json`)

```
GET https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities
```

- Permission: `AuditLog.Read.All`. Checked on Microsoft Learn, Dec 2026: beta only, global service only. The method page states no license. Verify in your tenant: Microsoft sign-in reports usually need Entra ID P1 or P2.
- The script reads `appId` and `lastSignInActivity.lastSignInDateTime`. Microsoft says the activity can include partial sign-ins and use as a resource, so a recent date does not prove use.
- An empty list says nothing about any app, so the script treats it as not read. Read it again before you report.
- A 403 or 400 here is a gap, not a stop: save `{"error": "<status>"}`. The script then reports "last sign-in unknown, license or permission gap" and applies no unused rule.

## 9. Config (`review-config.json`, in your own repo, outside the run folder)

```json
{
  "tenant_id": "<your tenant ID>",
  "microsoft_tenant_ids": ["<appOwnerOrganizationId of the Microsoft Graph service principal>"],
  "unused_days": 90,
  "credential_max_age_days": 365,
  "new_credential_days": 30,
  "agent_app_ids": [],
  "agent_name_contains": [],
  "extra_high_privilege": [],
  "ai_apps": [
    {"name": "<AI app you know>", "app_ids": ["<its application ID>"], "name_contains": ["<part of its name>"]}
  ]
}
```

Fill `microsoft_tenant_ids` from your own data: read the `appOwnerOrganizationId` of the Microsoft Graph service principal (appId `00000003-0000-0000-c000-000000000000`) in `sps.json`. Microsoft first-party apps carry that owner tenant, and most of the others carry a second one. Microsoft lists both: `f8cdef31-a31e-4b4a-93e4-5f571e91255a` and `72f988bf-86f1-41af-91ab-2d7cd011db47` ([Microsoft](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/governance/verify-first-party-apps-sign-in)). Put in the ones you see in your own read. The scripts say so when one is missing. The script skips those apps, unless one holds a credential that still works, and names the ones with a strong permission. Put only Microsoft's tenants here: every app of a tenant on this list is skipped. The script stops when your own tenant is on it, and says so in `not_checked` when it holds a tenant that Microsoft does not list.

`agent_app_ids` holds the application ID (`appId`) of each app of yours that runs an agent. An object ID does not work there. `agent_name_contains` marks every app whose name holds that part, for example `-agent`. `extra_high_privilege` takes a permission name as the script prints it, with its API when it has one: `user_impersonation on Azure Storage`. The script names each entry that matches nothing.

`ai_apps` is your own list of outside AI apps: assistants, meeting note takers, coding tools. Take each application ID from Entra ID > Enterprise applications in your tenant, or from the vendor's own page. A match by `name_contains` is only a hint, because anyone can register an app with that name, and the script flags it. Outside apps that are not on the list still come out when they can reach mail, files or calendar, so the list can start short.
