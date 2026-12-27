# Graph reads for entra-new-device-review

Read this at steps 2 and 4. Contents: 1 Devices · 2 Device events · 3 Sign-ins · 4 Probes · 5 Config · 6 Sources

Every call is a read with an application token from the agent's configured connector or environment. Save each response as JSON, unchanged. Follow `@odata.nextLink` until it is gone and join the pages into one `value` list. If a page fails after you waited and tried again, keep the rows you have and add the error: `{"value": [<rows>], "error": "<status>"}`. Never throw the rows away: a device code sign-in may be among them. The script uses them and says that the read is not whole. For the device list, read again instead: the script does not work on a cut list, because a missing page can hold the one device you look for. A single bad row does not stop it. Send dates in UTC, and URL-encode the filters.

Microsoft allows five requests in 10 seconds for one app in one tenant on the audit and sign-in logs. On a 429, wait as long as `Retry-After` says, then try again. So 60 entries in the plan, with two reads each, take about four minutes.

## 1. Devices (save as `devices.json`)

```
GET https://graph.microsoft.com/v1.0/devices?$select=id,deviceId,displayName,registrationDateTime,trustType,operatingSystem,operatingSystemVersion,physicalIds,isManaged,isCompliant,accountEnabled&$expand=registeredOwners($select=id)
```

- Permission: `Device.Read.All`. With this permission alone, an owner comes back with its type and `id`. The user's name comes from the sign-ins later.
- Read every device. Microsoft lists no filter for `registrationDateTime`, so the script picks the new ones.
- Verify in your tenant that `$select` and `$expand` work together. If they do not, leave out `$select=...&`.
- Do not use `/users/{id}/registeredDevices`: Microsoft does not support application permissions there.
- `$expand` returns at most 20 owners and no next page. The script marks a device with 20 as not checked.
- `physicalIds` is a field for Microsoft's own use, so its content can change. The script uses it for one weak sign only.

## 2. Device events (save as `audits.json`)

One read for each activity, joined into one `value` list:

```
GET https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$filter=activityDateTime ge <30 days ago> and activityDisplayName eq 'Add device'
GET ... activityDisplayName eq 'Register device'
GET ... activityDisplayName eq 'Add registered owner to device'
GET ... activityDisplayName eq 'Add registered users to device'
```

- Permission: `AuditLog.Read.All`. If you changed `look_back_days`, use that number.
- "Add device" is often started by Microsoft's Device Registration Service and then names no user. "Register device" can name the user. Verify in your tenant.
- If one of the four reads fails, join the rows of the others and add the error: `{"value": [<rows>], "error": "<status>"}`. The script uses the rows, and a new device with no sign is then "not checked".
- The docs do not say if a device event holds the `id` or the `deviceId`. The script tries both, in the targets and in the device ID entry of `additionalDetails`. `gaps.new_devices_with_no_audit_event` counts the new devices it found in no event.
- `gaps.audit_events_that_name_no_device` counts events that could not be tied to any device.
- If devices are new and the four reads hold no event at all, the script takes that as a failed read.

## 3. Sign-ins (save as `signins.json`)

`plan.json` holds `reads`, each with `user`, `from` and `to`. Make two calls for each entry:

```
GET https://graph.microsoft.com/beta/auditLogs/signIns?$filter=userId eq '<user>' and createdDateTime ge <from> and createdDateTime le <to>
GET https://graph.microsoft.com/beta/auditLogs/signIns?$filter=userId eq '<user>' and createdDateTime ge <from> and createdDateTime le <to> and signInEventTypes/any(t: t eq 'nonInteractiveUser')
```

- Permission: `AuditLog.Read.All`, with Entra ID P1 or P2.
- Send the header `Prefer: include-unknown-enum-members`. Without it, Graph can answer `unknownFutureValue` in place of a newer protocol name, and the script marks that read as not whole.
- Use beta. The v1.0 page does not list `authenticationProtocol` or `originalTransferMethod`, and the script refuses a read without them.
- The first call returns interactive sign-ins only. That is Microsoft's default. The second call returns the rest. Save each answer in its own half: the script marks a half that holds the other kind, another user or other hours.
- A page holds 1,000 sign-ins at most. An answer that ends on exactly a full page counts as not whole, because a lost next page looks the same. If the last page had no `@odata.nextLink`, read that user's sign-ins by hand.
- Do not add a filter on the protocol. Microsoft lists none for these two fields. The script picks the device code sign-ins.
- Do not use `$select`. A missing field makes the read count as not done.
- If nearly every device comes out as "a sign-in whose protocol Graph does not name", check that the header was sent.
- Verify in your tenant that the three filters work together.

Save everything in one file. Copy `user`, `from` and `to` from the plan:

```json
{"probes": [{"value": []}],
 "reads": [{"user": "<user id>", "from": "2026-12-17T10:05:00Z", "to": "2026-12-19T10:05:01Z",
            "interactive": {"value": []}, "noninteractive": {"error": "429"}}]}
```

## 4. Probes: how far back do the logs go?

A user with no device code sign-in and a log that was already deleted look the same. `plan.json` holds `probes`, a list of times, oldest first. For each one, ask for a single sign-in from before that time:

```
GET https://graph.microsoft.com/beta/auditLogs/signIns?$filter=createdDateTime le <probe>&$top=1
```

Here one page is enough: do not follow `@odata.nextLink`. Stop at the first probe that returns a sign-in, because the log then reaches at least that far. Save every response in `probes`. Without a probe that returns a sign-in, devices stay "not checked".

## 5. Config (`device-review-config.json`)

```json
{"link_window_hours": 24,
 "look_back_days": 30,
 "expected_devices": ["00000000-0000-4000-8000-000000000001"]}
```

- `link_window_hours`: how long after a device code sign-in a new device still counts as linked. 24 is our starting value. Microsoft saw devices added within 10 minutes in [some cases](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/). A longer window gives more rows to read.
- `look_back_days`: 30 is how long Entra keeps these logs on P1 and P2.
- `expected_devices`: the `id` or `deviceId` of each device that signs in with a code on purpose. IDs only. A list of names would hide any device that someone gives the same name.
- An ID that matches two devices hides neither of them.
- The script counts and lists what this list hides, with any failed read.
- Only a person on your team edits this list, after a call with the owner. The agent never adds a device to it.

## 6. Sources

Read in Dec 2026:

- Devices: https://learn.microsoft.com/en-us/graph/api/device-list?view=graph-rest-1.0 and https://learn.microsoft.com/en-us/graph/api/resources/device
- The limit of 20 with `$expand`: https://learn.microsoft.com/en-us/graph/query-parameters#expand
- Owners: https://learn.microsoft.com/en-us/graph/api/device-list-registeredowners?view=graph-rest-1.0
- Audit log: https://learn.microsoft.com/en-us/graph/api/directoryaudit-list and https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
- Sign-ins, beta: https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-beta and https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta
- Later activity keeps the device code mark: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows
- How long logs are kept: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention
- Request limits: https://learn.microsoft.com/en-us/graph/throttling-limits
- Blocking an account and how long access tokens last: https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access
- Turning off and deleting a device: https://learn.microsoft.com/en-us/entra/identity/devices/manage-device-identities and https://learn.microsoft.com/en-us/entra/identity/devices/faq
