# AWS calls for aws-key-blast-radius

Read this file at steps 2 to 5. Every call is a read. None of them uses the leaked secret: you call with your own read role. Checked against AWS docs, Dec 2026, except where a line says "verify in your tenant".

## 1. Which account owns the key (step 2)

`sts get-access-key-info --access-key-id <key id>`, called with any of your own credentials. It returns `Account`. It does not say whether the key is active, inactive or deleted. A deleted key can return an error. Save as `keyinfo.json`: `{"<key id>": <result or {"Error": {...}}>}`.

- An `ASIA` key is a temporary STS credential. The script stops there and says so. Find who requested it in that account's CloudTrail STS events.
- An account that is not in your `accounts.json` may not be yours. Stop for that key and tell the responder the account ID.

## 2. The IAM user and last use (step 3, in the owning account, with its read role)

- `iam get-access-key-last-used --access-key-id <key id>`: `UserName`, and `AccessKeyLastUsed` with `LastUsedDate`, `ServiceName`, `Region`. A never-used key has no date and `N/A` for service and Region. An unknown key gives `NoSuchEntity` (verify in your tenant). Save as `lastused.json`.
- For that user, save one object in `users.json` under `"<account id>/<user name>"`:
  - `access_keys`: `iam list-access-keys --user-name <user>` (status and create date of each key)
  - `tags`: `iam list-user-tags --user-name <user>`
  - `attached`: `iam list-attached-user-policies --user-name <user>`
  - `inline`: for each name from `iam list-user-policies`, the `PolicyDocument` from `iam get-user-policy`
  - `groups`: for each group from `iam list-groups-for-user`, its `name`, `attached` (`iam list-attached-group-policies`) and `inline` (`iam list-group-policies` and `iam get-group-policy`)
  - `managed_docs`: for each customer-managed policy ARN, `iam get-policy` for `DefaultVersionId`, then `iam get-policy-version` for the document. AWS-managed policies are judged by name.
  - `service_last_accessed`: `iam generate-service-last-accessed-details --arn <user arn>`, then `iam get-service-last-accessed-details --job-id <id>` until `JobStatus` is `COMPLETED`.

## 3. Who calls with the key (step 4)

`cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<key id> --start-time <90 days ago> --max-results 50`, in every Region where the account is active (start with the Region from `GetAccessKeyLastUsed`, and `us-east-1`, where IAM and other global events land).

- Facts from AWS docs: event history keeps 90 days of management events per Region. Data events (for example S3 object reads) are not in it. One lookup attribute per call. `MaxResults` is 50 at most. The limit is 2 requests per second per account and Region. Follow `NextToken` until it is gone; a page can be empty and still carry a token.
- On a throttling error, wait and retry the same page. If you give up on a Region, mark it `"complete": false`. The script then marks the key `partial`.
- Save as `events.json`: `{"<key id>": {"regions": {"<region>": {"complete": true, "events": [...]}}}}`. Keep the raw `CloudTrailEvent` string; the script reads `sourceIPAddress`, `userAgent`, `errorCode` and `eventTime` from it and keeps only a summary per caller.

## 4. Who created the key (step 4, optional)

`cloudtrail lookup-events --lookup-attributes AttributeKey=ResourceName,AttributeValue=<key id>` in `us-east-1`, and keep events with `EventName` `CreateAccessKey`. Save as `creators.json`: `{"<key id>": [...]}`. This finds the creator only if the key was made in the last 90 days. Verify in your tenant that the key ID shows as a resource name on that event.

## Managed policy

AWS's `SecurityAudit` managed policy covers most of these reads. Verify in your tenant that it covers `cloudtrail:LookupEvents`, `iam:GenerateServiceLastAccessedDetails` and `sts:GetAccessKeyInfo`. If it does not, add only those three actions to the read role.
