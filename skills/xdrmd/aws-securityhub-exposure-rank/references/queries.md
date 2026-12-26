# Reads for aws-securityhub-exposure-rank

Read this at steps 2 to 4. Every call is a read. Credentials come from the agent's configured AWS connector, profile or role. Never ask the user to paste an access key. Save each response as JSON, unchanged.

## 1. Which API path

AWS now calls the earlier service AWS Security Hub CSPM. Its findings use the AWS Security Finding Format (ASFF) and the `GetFindings` call. AWS also offers a newer Security Hub with OCSF findings and `GetFindingsV2`. This skill reads the ASFF path only. If your team uses only the newer Security Hub, this version does not fit: say so and stop. Verify in your tenant which one holds your findings.

## 2. Findings (save as `findings.json`)

Run once per account and Region in the config, or once in the aggregation Region if you use cross-Region aggregation.

```
securityhub:GetFindings
{
  "Filters": {
    "RecordState":    [{"Value": "ACTIVE",   "Comparison": "EQUALS"}],
    "WorkflowStatus": [{"Value": "NEW",      "Comparison": "EQUALS"}, {"Value": "NOTIFIED", "Comparison": "EQUALS"}],
    "SeverityLabel":  [{"Value": "CRITICAL", "Comparison": "EQUALS"}, {"Value": "HIGH",     "Comparison": "EQUALS"}]
  },
  "MaxResults": 100
}
```

- Checked on the AWS API reference, Dec 2026: these filter names exist; `WorkflowStatus` takes `NEW`, `NOTIFIED`, `SUPPRESSED`, `RESOLVED`; a request takes up to 10 filter attributes and up to 20 values each.
- Follow `NextToken` until it is gone. Join every page into one `{"Findings": [...]}` with no `NextToken`. The script stops on a leftover `NextToken` or an error body.
- The script applies the same filters again, so a wider read is safe.
- Permission: the AWS managed policy `AWSSecurityHubReadOnlyAccess`.

What the script reads from each finding: `Id`, `AwsAccountId`, `Region`, `RecordState`, `Workflow.Status`, `Severity.Label`, `Title`, `Types`, `Compliance.Status` and `Compliance.SecurityControlId`, `Resources[]` (`Type`, `Id`, `Region`, `Tags`, `Details`), and `Vulnerabilities[]` (`Id`, `ExploitAvailable`, `EpssScore`). Checked on the AWS API reference, Dec 2026: `Vulnerability.ExploitAvailable` is `YES` or `NO`, and `EpssScore` is a number.

## 3. Owner tags (optional, save as `tags.json`)

Findings often carry resource tags. For resources with no owner tag in the finding:

```
tag:GetResources   {"ResourceARNList": ["<arn>", ...]}     (up to 100 ARNs per call)
```

Group the ARNs by account and Region, and call each group in its own account and Region, up to 100 ARNs per call. Join the results into one `{"ResourceTagMappingList": [...]}`. Send no pagination parameter with `ResourceARNList`: AWS rejects that. A resource missing from the reply has no tag, does not exist, or was asked for in the wrong account or Region. Checked Dec 8, 2026: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html.

Permission: `tag:GetResources`. `AWSSecurityHubReadOnlyAccess` does not include it, so add it to the read role. Checked Dec 21, 2026: https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSSecurityHubReadOnlyAccess.html.

## 4. CISA KEV (save as `kev.json`)

`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`. Inbound download only. Nothing goes to CISA. Use no mirror.

## 5. Config (`rank-config.json`, in your own repo, outside the run folder)

```json
{"accounts": ["000000000000"], "regions": ["us-east-1"], "owner_tag_key": "owner", "exposure_controls": []}
```

## How the script decides "exposed"

A resource counts as exposed when any of these holds:

| Signal | Source |
|---|---|
| A failed control in the list below | `Compliance.SecurityControlId`, `Compliance.Status = FAILED` |
| A public IPv4 or IPv6 address on the instance | `Resources[].Details.AwsEc2Instance.IpV4Addresses`, `IpV6Addresses` |
| An internet-facing load balancer | `Details.AwsElbv2LoadBalancer.Scheme`, `Details.AwsElbLoadBalancer.Scheme` |
| A finding type with "Network Reachability" | `Types` (Amazon Inspector network reachability; verify in your tenant) |

Exposure controls (titles checked on the AWS control reference, Dec 2026): EC2.9 (instance has a public IPv4 address), EC2.13 (port 22 open to the internet), EC2.14 (port 3389 open to the internet), EC2.18 (unrestricted traffic to unauthorized ports), EC2.19 (unrestricted access to high-risk ports, critical), S3.2 and S3.3 (bucket does not block public read or write, critical), S3.8 (bucket does not block public access). A failed exposure control marks the resource it names. A security group finding marks the security group, not the instances behind it: the summary says so.
