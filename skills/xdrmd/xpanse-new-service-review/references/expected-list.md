# Expected list

Read this before the first run, and when the engineer asks to stop seeing a service.

The expected list is a JSON file the team keeps in its own repo. It holds services the team knows and wants public. The script marks a matching service as expected only when it has no risk tag. A risky service is never expected.

```json
{
  "allowed": [
    {"domain_suffix": "www.example.invalid", "ports": [80, 443], "protocols": ["tcp"], "reason": "public website"},
    {"domain_suffix": ".mail.example.invalid", "ports": [25, 465, 587], "reason": "mail gateway"},
    {"domain_suffix": "status.example.invalid", "ports": [443], "reason": "status page, owner team-platform"},
    {"ip_cidrs": ["198.51.100.0/24"], "ports": [80, 443], "reason": "CDN edge range, owner team-platform"}
  ]
}
```

Rules for the file:

- Every entry has a `reason` with the owner team. The script stops with an error on an entry with no reason.
- Every entry has a `domain_suffix`, an `ip_cidrs` list, or both. The script stops with an error on an entry with neither, because it would match every service.
- The script stops with an error on a rule that is too wide: an IPv4 CIDR wider than /16, an IPv6 CIDR wider than /32 (this covers `0.0.0.0/0` and `::/0`), or a `domain_suffix` with fewer than two labels (such as `com`). This catches known patterns only. Code review still decides what is too wide.
- `domain_suffix` matches the name itself and its subdomains, at a label boundary: `status.example.invalid` matches `a.status.example.invalid` and never `devstatus.example.invalid`.
- All conditions in one entry must hold: suffix, CIDR, ports and protocols.
- A service that Xpanse found on a shared IP (`ColocatedOnIp`) is never expected, whatever the list says. A person checks that it is ours.
- The output counts the rows each entry matched (`expected_rule_hits`). An entry that matches many rows is too wide. Narrow it.
- Review the list each quarter. Remove entries for services that are gone.
- Changes to the list go through the team's normal code review. The skill never edits it.
