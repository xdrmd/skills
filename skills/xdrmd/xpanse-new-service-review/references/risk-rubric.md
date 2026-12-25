# Risk rubric

Read this at step 6, before you change a verdict.

## Risky: file a ticket

| Tag | What it is | Why it is risky |
|---|---|---|
| remote-admin | RDP, SSH, Telnet, VNC, WinRM, remote support tools | Direct target for password spraying and remote exploits. RDP and Telnet on the internet are almost never intended |
| database | MySQL, PostgreSQL, SQL Server, MongoDB, Redis, Elasticsearch, Memcached | Databases do not take internet traffic. Many ship with weak or no auth |
| file-share | SMB, FTP, NFS, rsync | Old protocols, often anonymous, often clear text |
| dev-tool | Jenkins, GitLab, Grafana, Kibana, Jupyter, Kubernetes API, Docker API, etcd | Build and admin tools hold secrets and run code |
| dev-host | Hostnames with dev, test, staging, uat, qa, sandbox, demo | Non-production hosts get fewer patches and often copy production data |
| login-page | VPN portals, SSO and sign-in pages, management consoles, webmail | Expected sometimes. Each one needs MFA and an owner. The words admin and portal alone are a weak signal: the script notes them and adds no tag |
| weak-tls | Expired or self-signed certificates, old TLS versions. The script sets it only from Xpanse `active_classifications`, never from words in a service name | A sign that nobody maintains the service |
| no-tls-login | Login over plain HTTP. Set only from `active_classifications` | Credentials in clear text |
| inferred-cve | Xpanse inferred CVEs from the banner, score 7 or higher | Xpanse did not confirm them. The owner checks the version |

## Judgement the script does not apply

- **Two signals beat one.** A login page on a dev host is worse than either alone. List it first.
- **SSH alone is common.** SSH on a bastion with a known name is often expected. Leave it risky until the expected list covers it, but rank it below RDP and databases.
- **A port with no service name** (only "HTTP server on 8080") is unknown. Do not call it risky on the port alone, except for the ports in the remote-admin and database rows.
- **Shared IPs.** `discovery_type: ColocatedOnIp` means Xpanse saw the service on an IP that also serves the organization. The service may belong to someone else, for example a shared CDN or hosting IP. Keep the row. Say "check that it is ours".
- **Cloud provider.** `externally_detected_providers` tells the next skill where to look. A row with no cloud provider will likely end with no AWS match. Say so in the summary.
- **Noise.** CDN edge nodes, mail servers on 25, 465 and 587, and the public website on 80 and 443 are usually expected. Add them to the expected list once (CDN ranges as `ip_cidrs`) and stop reviewing them.
- **Still active.** An earlier finding that is still active after 14 days goes first in the summary, whatever its issue status says. An issue marked Done with the service still active is the case that matters most.

## Never

- Never move a row to expected by judgement. Only the expected list does that, so the team can audit it.
- Never connect to a service to confirm a guess. The skill reads Xpanse data only.
