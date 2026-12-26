# Graph reads for entra-agent-identity-review

Read this at steps 2 to 4. Every call is a read with an application token from the agent's configured connector or environment. Save each response as JSON, unchanged. Follow `@odata.nextLink` until it is gone and join the pages into one `value` list. If a page fails, save `{"error": "<status>"}`: the script stops on an error body or a leftover `@odata.nextLink` (except the two optional reads below).

## 1. App registrations (save as `apps.json`)

```
GET https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials,requiredResourceAccess&$top=999
```

Permission: `Application.Read.All`. Graph returns credential metadata only (`keyId`, `startDateTime`, `endDateTime`, `displayName`). It never returns a secret value on this read.

## 2. Service principals (save as `sps.json`)

```
GET https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,accountEnabled,tags,createdDateTime,passwordCredentials,keyCredentials,appRoles&$top=100
```

Page size: 100 is the default and the maximum for this list, so follow `@odata.nextLink` on every page until it is gone. Checked Dec 24, 2026: https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0. The app registrations in section 1 allow 999.

Permission: `Application.Read.All`. `appRoles` lets the script turn an app role ID into a permission name, for example `Directory.ReadWrite.All`.

## 3. Agent identities (optional, save as `agents.json`)

```
GET https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$top=100
```

Permission: `AgentIdentity.Read.All`. Checked on Microsoft Learn, Dec 2026: the list is in the v1.0 reference and returns only agent identity objects, at most 100 per page. If your tenant has no Entra Agent ID, or you do not grant this permission, leave the file out. The script then marks an app as an agent only when your config lists it, and labels it "tagged by your config". It never guesses that an app is an AI agent.

## 4. Owners (save as `owners.json`)

```
GET https://graph.microsoft.com/v1.0/applications/{id}/owners
GET https://graph.microsoft.com/v1.0/servicePrincipals/{id}/owners
```

- Run both for every object in steps 1 to 3. Save `{"<object id>": <response>, ...}`.
- Permission: `Application.Read.All`. Checked on Microsoft Learn, Dec 2026: with only this permission, a user owner comes back with `@odata.type` and `id`, and the other fields are null. Step 5 reads the user.

## 5. Owner users (save as `users.json`)

```
GET https://graph.microsoft.com/v1.0/users/{id}?$select=id,userPrincipalName,accountEnabled
```

Permission: `User.Read.All`. A 404 means the user is gone: save `{"error": "404"}` for that ID. The script counts it as a gone owner.

## 6. Application permissions granted (save as `assignments.json`)

```
GET https://graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignments
```

Run it for every service principal. Save `{"<service principal id>": <response>, ...}`. Permission: `Application.Read.All`. Checked on Microsoft Learn, Dec 2026.

## 7. Delegated grants (optional, save as `grants.json`)

```
GET https://graph.microsoft.com/v1.0/oauth2PermissionGrants
```

Permission: `Directory.Read.All`. Checked on Microsoft Learn, Dec 2026: Microsoft lists `Directory.Read.All` as the least-privileged application permission for this list and for `servicePrincipals/{id}/oauth2PermissionGrants`. That permission reads most of the directory. Grant it only if the IAM lead wants delegated grants in the review. Without the file, the summary says "delegated grants not read".

## 8. Last sign-in per app (optional, save as `signins.json`)

```
GET https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities
```

- Permission: `AuditLog.Read.All`. Checked on Microsoft Learn, Dec 2026: beta only, global service only. The method page states no licence. Verify in your tenant: Microsoft sign-in reports usually need Entra ID P1 or P2.
- The script reads `appId` and `lastSignInActivity.lastSignInDateTime`.
- A 403 or 400 here is a gap, not a stop: save `{"error": "<status>"}`. The script then reports "last sign-in unknown, licence or permission gap" and applies no unused rule.

## 9. Config (`review-config.json`, in your own repo, outside the run folder)

```json
{
  "tenant_id": "<your tenant ID>",
  "microsoft_tenant_ids": ["<appOwnerOrganizationId of the Microsoft Graph service principal>"],
  "unused_days": 90,
  "credential_max_age_days": 365,
  "agent_app_ids": [],
  "agent_name_contains": [],
  "extra_high_privilege": []
}
```

Fill `microsoft_tenant_ids` from your own data: read the `appOwnerOrganizationId` of the Microsoft Graph service principal (appId `00000003-0000-0000-c000-000000000000`) in `sps.json`. Microsoft first-party apps carry that owner tenant. The script skips them.
