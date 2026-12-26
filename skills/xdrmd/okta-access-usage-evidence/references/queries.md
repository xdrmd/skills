# Okta reads for okta-access-usage-evidence

Read this at steps 2 to 4. Every call is a read with an OAuth 2.0 service app token (private key JWT) from the agent's configured connector or environment. Never ask the user to paste an API token or a key. Save each response as JSON, unchanged.

Paging: Okta pages with the `Link` header. Follow `rel="next"` until it is gone and join the pages into one list. Do not build the `after` cursor yourself. A failed page is saved as its error body (`{"errorCode": ...}`): the script stops on it.

Rate limits: on HTTP 429, wait until the time in the `X-Rate-Limit-Reset` header (UTC epoch seconds), then repeat the same call. Never save a 429 body as the result. The System Log returns error `E0000047` when the rate limit is hit. Checked on the Okta System Log query page, Dec 2026. Each System Log query times out after 30 seconds.

## 1. Active apps (save as `apps.json`)

```
GET https://{your-org}.okta.com/api/v1/apps?filter=status eq "ACTIVE"&limit=200
```

Scope: `okta.apps.read`. The script reads `id`, `label`, `status` and `signOnMode`.

## 2. Assignments per app

```
GET https://{your-org}.okta.com/api/v1/apps/{appId}/users?limit=500     -> app-users.json  {"<appId>": [...]}
GET https://{your-org}.okta.com/api/v1/apps/{appId}/groups?limit=200    -> app-groups.json {"<appId>": [...]}
GET https://{your-org}.okta.com/api/v1/groups/{groupId}                 -> groups.json     {"<groupId>": {...}}  (optional)
```

- Scopes: `okta.apps.read`, and `okta.groups.read` for the group names. Verify in your tenant: the Okta scopes page does not map scopes to these endpoints. Listing app users may also need `okta.users.read`.
- An app user with `"scope": "GROUP"` got the app through a group.

## 3. Users (save as `users.json`)

```
GET https://{your-org}.okta.com/api/v1/users/{id}
```

Scope: `okta.users.read`. Run it for every assigned user and for every `managerId` you find. Save `{"<userId>": <user>, ...}`. The script reads `id`, `status`, `profile.login`, `profile.email`, `profile.secondEmail`, `profile.managerId` and `profile.manager`.

## 4. SSO events per app (save as `logs.json`)

```
GET https://{your-org}.okta.com/api/v1/logs?filter=eventType eq "user.authentication.sso" and target.id eq "{appId}"&since={window start}&until={now}&limit=1000
```

- Scope: `okta.logs.read`.
- Run it once per app with a sign-on mode in `sso_sign_on_modes`. Set both `since` and `until`, so the query has a last page. Save `{"<appId>": [events], ...}`.
- Retention: checked on the Okta System Log query page, Dec 2026: data older than 90 days is not returned. The script refuses a window over 90 days.
- Keep only what the script needs. Do not store the full System Log elsewhere.

## 5. Admin role for the service app

The service app needs an admin role assigned to it, as well as the scopes. Verify in your tenant that the Read-only Administrator role is enough. Do not assign Super Administrator for this skill.

## 6. Config (`usage-config.json`, in your own repo, outside the run folder)

```json
{
  "window_days": 90,
  "sso_sign_on_modes": ["SAML_2_0", "SAML_1_1", "OPENID_CONNECT", "WS_FEDERATION"],
  "app_owners": {"<appId>": "owner-01@example.com"},
  "high_privilege_apps": ["<appId of your cloud console or admin app>"]
}
```
