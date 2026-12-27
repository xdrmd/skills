# xdr.md skills

The open community library of agent skills for the security tools you already run. Each skill is a `SKILL.md` file, with its scripts and references, that Claude Code and other agents can read.

Each skill has a page on [xdr.md](https://xdr.md) that shows what it reads, what it changes and how it was checked.

## Skills

| Skill | Tools | Mode |
|---|---|---|
| [entra-risky-user-triage](skills/xdrmd/entra-risky-user-triage/SKILL.md) | Microsoft Entra ID, Microsoft Defender XDR | Read-only |
| [entra-user-attest](skills/xdrmd/entra-user-attest/SKILL.md) | Microsoft Entra ID, Slack | Takes action: one Slack message per user, after approval |
| [entra-agent-identity-review](skills/xdrmd/entra-agent-identity-review/SKILL.md) | Microsoft Entra ID | Read-only |
| [entra-new-device-review](skills/xdrmd/entra-new-device-review/SKILL.md) | Microsoft Entra ID | Read-only |
| [okta-access-usage-evidence](skills/xdrmd/okta-access-usage-evidence/SKILL.md) | Okta | Read-only |
| [spotlight-kev-prioritize](skills/xdrmd/spotlight-kev-prioritize/SKILL.md) | CrowdStrike Falcon Spotlight, CISA KEV | Read-only |
| [aws-securityhub-exposure-rank](skills/xdrmd/aws-securityhub-exposure-rank/SKILL.md) | AWS Security Hub CSPM, CISA KEV | Read-only |
| [exposure-fix-route](skills/xdrmd/exposure-fix-route/SKILL.md) | Jira, Slack, Microsoft Teams, Spotlight, Xpanse, AWS Security Hub CSPM | Takes action: one Jira issue and one channel post per owner team, after approval |
| [purview-dlp-alert-flow-check](skills/xdrmd/purview-dlp-alert-flow-check/SKILL.md) | Microsoft Purview DLP, Microsoft Defender XDR | Read-only |
| [purview-dlp-triage](skills/xdrmd/purview-dlp-triage/SKILL.md) | Microsoft Purview DLP, Microsoft Defender XDR, Microsoft Entra ID | Read-only |
| [dlp-user-attest](skills/xdrmd/dlp-user-attest/SKILL.md) | Slack | Takes action: one Slack message per person, and one to the manager if needed, after approval |
| [xpanse-new-service-review](skills/xdrmd/xpanse-new-service-review/SKILL.md) | Cortex Xpanse | Read-only |
| [github-secret-alert-triage](skills/xdrmd/github-secret-alert-triage/SKILL.md) | GitHub secret scanning | Read-only |
| [aws-key-blast-radius](skills/xdrmd/aws-key-blast-radius/SKILL.md) | AWS IAM, AWS CloudTrail | Read-only |
| [secret-rotate-request](skills/xdrmd/secret-rotate-request/SKILL.md) | Slack, Jira, AWS IAM, GitHub | Takes action: one Slack message per owner and one Jira issue per secret, after approval |
| [sentinel-noisy-rule-report](skills/xdrmd/sentinel-noisy-rule-report/SKILL.md) | Microsoft Sentinel | Read-only |
| [sentinel-rule-backtest](skills/xdrmd/sentinel-rule-backtest/SKILL.md) | Microsoft Sentinel | Read-only |
| [sentinel-rule-tune-draft](skills/xdrmd/sentinel-rule-tune-draft/SKILL.md) | GitHub, Slack | Takes action: one draft pull request and one owner message, after approval |
| [splunk-noisy-detection-report](skills/xdrmd/splunk-noisy-detection-report/SKILL.md) | Splunk Enterprise Security | Read-only |

## Use a skill

Copy a skill folder into `.claude/skills/` in your project, or use the download command on its page at xdr.md. Each script runs a self-test on built-in data, with no tenant and no network:

```bash
python3 -I .claude/skills/<skill>/scripts/<script>.py --selftest
```

Check the format of every skill with `node tools/validate.mjs`.

## Propose a skill

Open an issue with the form "Propose a skill", or a pull request with the skill folder. Your own agent can do either. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Report a problem

Email hello@xdr.md.

MIT licensed. See [LICENSE](LICENSE).
