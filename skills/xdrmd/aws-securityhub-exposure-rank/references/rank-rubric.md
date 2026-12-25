# Ranking rules

Read this at step 5. These are our rules. AWS does not set them.

| Bucket | Holds | Why first |
|---|---|---|
| 1. kev-and-exposed | A CVE in CISA KEV on a resource with an exposure signal | Known exploitation and a way in |
| 2. exploit-and-exposed | `ExploitAvailable = YES` on an exposed resource | Public exploit and a way in |
| 3. critical-posture-on-exposed | A failed critical control on an exposed resource, for example EC2.19 | An open door with no CVE needed |
| 4. other | Everything else that is critical or high | Still open, less reachable |

Inside a bucket: KEV first, then known ransomware use, then critical before high, then the higher EPSS score.

- Findings that share a resource and a CVE (or a control) merge into one item, with all their finding IDs.
- The owner is the resource's owner tag (key from config), from the finding or the Tagging API. With no tag, the owner key is the account ID, and exposure-fix-route maps the account to a team.
- "No internet exposure seen in the findings" means only that. A resource behind a public load balancer or a NAT rule may not show it.
- The skill never changes a finding's workflow status and never suppresses a finding. A risk exception belongs in the ticket, with a risk owner and an end date.
