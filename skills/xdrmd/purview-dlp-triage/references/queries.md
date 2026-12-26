# Reads for purview-dlp-triage

Read this file at steps 2 to 4. Every call is a read. Checked against Microsoft Learn, Dec 2026, except where a line says "verify in your tenant".

## 1. Open DLP alerts (step 2)

```
GET https://graph.microsoft.com/v1.0/security/alerts_v2?$filter=serviceSource eq 'dataLossPrevention' and status ne 'resolved'
```

- Permission: `SecurityAlert.Read.All` (application). Delegated calls also need Security Reader or higher.
- Follow `@odata.nextLink` until it is gone. Save `{"pages": [<each page>]}` as `alerts.json`.
- The script reads `id`, `title`, `severity`, `status`, `createdDateTime`, `firstActivityDateTime`, `lastActivityDateTime` and the `evidence` list: `userEvidence` and `mailboxEvidence` (the user), `fileEvidence` (file name), `analyzedMessageEvidence` (`internetMessageId` and recipient domains) and `urlEvidence` (domain only). `ipEvidence` and `cloudApplicationEvidence` are skipped. A `deviceEvidence` or any other type is listed in `not_read`, and the alert is never "expected".
- Verify in your tenant that your email alerts carry `analyzedMessageEvidence`. Check too whether an email with an attachment also lists the attachment as `fileEvidence`: no rule row names it, so such an alert is `unknown`. Without message evidence an alert can't be tied to its own rule match, and the best it can get is `needs-context`. Microsoft does not put the DLP policy or the sensitive information types in alert evidence, so section 2 adds them.

## 2. DLP rule matches, 30 days (step 3)

`POST https://graph.microsoft.com/v1.0/security/runHuntingQuery` with `ThreatHunting.Read.All`, body `{"Query": "<KQL>"}`. Advanced hunting keeps 30 days and returns at most 100,000 rows and 50 MB. If the answer reaches the row limit, or the call fails on size, run it week by week and save the answers as a list: `[<week 1>, <week 2>, ...]`. The script counts a row that stands in two answers once.

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType =~ "DlpRuleMatch"
| extend R = parse_json(tostring(RawEventData))
| extend AccountUpn = tolower(tostring(R.UserId)), Workload = tostring(R.Workload),
         ObjectName = tostring(R.SharePointMetaData.FileName),
         FileUrl = coalesce(tostring(R.SharePointMetaData.FilePathUrl), tostring(R.ObjectId)),
         MessageId = tostring(R.ExchangeMetaData.MessageID), RecipientCount = toint(R.ExchangeMetaData.RecipientCount),
         Destinations = extract_all(@"@([^""',;<>\s\[\]()]+)", tostring(pack_array(R.ExchangeMetaData.To, R.ExchangeMetaData.CC, R.ExchangeMetaData.BCC)))
| extend Policies = R.PolicyDetails
| mv-expand P = iff(array_length(Policies) > 0, Policies, dynamic([null]))
| extend Rules = P.Rules
| mv-expand Rule = iff(array_length(Rules) > 0, Rules, dynamic([null]))
| extend Infos = Rule.ConditionsMatched.SensitiveInformation
| mv-expand SI = iff(array_length(Infos) > 0, Infos, dynamic([null]))
| summarize SensitiveTypes = make_set(tostring(SI.SensitiveInformationTypeName)), SensitiveCount = sum(toint(SI.Count)),
            CountsMissing = countif(isnull(toint(SI.Count)))
    by Timestamp, AccountUpn, PolicyName = tostring(P.PolicyName), Workload, ObjectName, FileUrl, MessageId, RecipientCount, Destinations = tostring(Destinations)
```

- **The table must be filled.** `CloudAppEvents` holds these matches only when Microsoft Defender for Cloud Apps is connected to Microsoft 365 activities. If the answer has 0 rows and there are open alerts, check that connection first: every alert comes out `unknown` until then.
- The field names inside `RawEventData` follow the DLP audit schema (`PolicyDetails`, `Rules`, `ConditionsMatched`, `SensitiveInformation`, `ExchangeMetaData`, `SharePointMetaData`). Verify in your tenant that `CloudAppEvents` carries them for your workloads.
- `FileUrl` is the file's address. Microsoft's audit schema says that `ObjectId` holds the full path of the file for SharePoint and OneDrive activity. Verify in your tenant that `FilePathUrl` or `ObjectId` holds a full `https://` address for DLP matches. A file with no address counts under `file_address_unknown`, and the analyst looks it up.
- A match belongs to an alert only when the same user made it between 2 hours before the alert's first activity and 2 hours after its last, and the alert's title names its policy. Microsoft can group many events into one alert, so the whole span counts. The policy name is read only from the part of the title before "matched": what follows can hold the email subject. When another open alert names the row's message ID and this one does not, the row belongs to that other alert. Any other match near the alert is not joined.
- One email can match several policies, and each match is a row of its own. For a message that the alert names, and for the message of a rule match that is joined by time, the script reads every row with that message ID, whatever its policy or time. An email row with no message ID puts the alert in `unknown`. `other_policies_in_this_email` names those policies. With no row of the alert's own policy, the alert is `unknown` at best.
- Other matches of the same user near the alert count under `other_policy_match`. If no open alert names their message, the alert is `unknown` and `not_read` says why when one of them holds an always-exposure type that can have left the company, went to a personal domain, holds `large_count` items or more for a domain that is not sanctioned, or has no policy name. A match with no user at all counts under `match_without_user`.
- When two policies find the same types in the same email, the higher count stands. When their types overlap only in part, the reason says "up to".
- `mv-expand` drops a row when its list is empty. The `iff` lines keep such a match, with an empty type, so it lands in `not_read` and is never lost.
- A recipient domain with an unusual character is kept whole and then fails the script's own test. It is never cut down to a known domain.
- `RecipientCount` and `CountsMissing` prove that the row is whole. Fewer addresses than recipients, or a count that could not be read, puts the alert in `unknown`. Hunting times carry 7 decimals; the script reads them, and a time with no zone is UTC.
- The query keeps recipient domains only, never full addresses, and never the email subject, the message body or matched content. Seeing matched content needs the "data classification content viewer" role; this skill never uses it.
- `Destinations` comes from email recipients only. A SharePoint or OneDrive match carries no destination, so the script marks it `sharing: not-checked` and does not count the file's own `sharepoint.com` address as a destination. The analyst checks the file's sharing.
- Endpoint DLP events may not land here. Alerts with no matching row get bucket `unknown` and a gap count. Verify in your tenant.

## 3. Who the user is (step 4)

For each user principal name in the alerts:

```
GET https://graph.microsoft.com/v1.0/users/{upn}?$select=department,jobTitle,employeeType,userType,accountEnabled&$expand=manager($select=userPrincipalName)
```

- Permission: `User.Read.All` (application). `department` is not in the default property set, so the call must `$select` it.
- Verify in your tenant that `$expand=manager` answers with application permissions. If it does not, call `GET /users/{upn}/manager`. If that fails too, leave the manager out: the script records the gap and never guesses one. A user who is their own manager in the directory counts as one with no manager. Okta (`okta.users.read`, profile `managerId`) is the other source where Okta is the identity provider.
- Save as `users.json`: `{"<upn>": <result>}`. Save an error body as it is; the script counts it as "user not read". An answer with no `accountEnabled` or no `userType` leaves the guest and disabled state unknown, never "no".

## 4. The team config (step 1)

`dlp-triage-config.json`, kept in your own repo, written by the data security lead:

```json
{
  "internal_domains": ["example.com"],
  "sanctioned_domains": ["payments.example.net"],
  "personal_domains": ["webmail.example.org"],
  "always_exposure_types": ["Azure Storage Account Key"],
  "large_count": 50,
  "repeat_threshold": 5,
  "business_rules": [
    {"name": "Finance cards to the payment processor", "department": "Finance",
     "types": ["Credit Card Number"], "domains": ["payments.example.net"]}
  ]
}
```

A business rule matches when the user's department, every sensitive type and every destination fit it, and at least one destination is a domain of the rule. A colleague in copy is fine; an email that went only to colleagues does not fit. Each rule needs all four keys, filled in. The script stops on a key it does not know, on a rule with a key missing or empty, and when `internal_domains`, `personal_domains` or `always_exposure_types` is missing or empty: a storage key sent to a private mailbox would then look routine. `sanctioned_domains` and `business_rules` can stay empty. `large_count` counts as 50 and `repeat_threshold` as 5 when you leave them out.
