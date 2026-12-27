# Exception rules

Read this at step 7. These are our rules, not Microsoft's. The IAM lead can change the thresholds in config.

| Rule | Fires when | Why it matters |
|---|---|---|
| High-privilege permission granted and not used | A high-privilege permission and no sign-in in the unused window | The best target: power with no one watching it. Ranked first |
| High-privilege permission | The identity holds a permission on the list below | One stolen secret gives tenant-scale reach |
| No owner | The app and its service principal have no owner | Nobody can say keep or remove |
| No owner, agent identity or blueprint | An agent identity, or the blueprint it is made from, with no owner. Its sponsor was not read | The sponsor is the person to ask. Not ranked as an orphan. Microsoft lets a blueprint's service principal be created with no sponsor, so when there is none, the IAM lead decides who answers |
| No owner that this read can confirm | The only owners on record are of a kind that the script does not know, or agent identities while `agents.json` was not read | Someone is on record. Look them up in Entra ID |
| Every owner is disabled or gone | Each owner is a disabled or deleted user, or an app, agent identity or blueprint that is disabled or missing here. A deleted user counts only with a saved 404 | The same, but it looks owned |
| Credential | A secret or certificate with no end date, a lifetime over the limit (default 365 days), or an age over the limit while still valid | Long-lived secrets leak and stay useful |
| New credential | A secret or certificate valid since a date in the last 30 days (default), valid from a later date, or with no start date | An attacker who gets into an app often adds a secret to keep access. A planned rotation shows up here too |
| Permission that this read cannot explain | The read holds a permission ID but not its name, or a strong name on another company's API | It could be a strong one. Look it up in Entra ID |
| Change or send for one user at a time | One user's own yes to a permission that can change or send, inbox rules included | Smaller reach than the whole tenant. Ranked lower |
| Blueprint holds a strong permission | The blueprint of an agent identity holds one | The agent can inherit it. Check inheritable permissions on the blueprint |
| Credential on a Microsoft app | A secret or certificate that still works on an app that Microsoft runs | A known way to use a trusted app. It can also be left over from a hybrid Exchange setup, where Microsoft advises a clean-up ([Microsoft](https://learn.microsoft.com/en-us/exchange/hybrid-deployment/deploy-dedicated-hybrid-app)). Find out who added it |
| No sign-in in the window | Last sign-in older than the unused window (default 90 days), or never and created before the window | Unused access is risk with no benefit |

Not exceptions: Microsoft first-party apps with no working credential (left off, and the ones with a strong permission in your tenant are named under `microsoft_apps_with_strong_permissions`), disabled service principals with no other rule, expired credentials. Managed identities get no owner rule: their Azure resource owns them. Their certificates get no new-credential rule, because each one is replaced after 45 days ([Microsoft](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq)). A secret on a managed identity is listed.

New credential, how to read it: Graph gives no "added on" date. The script uses `startDateTime`, "the date and time at which the password becomes valid", which is optional ([Microsoft](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential?view=graph-rest-1.0)). So an old start date does not prove an old secret. To see who added it and when, open the app's audit log in Entra ID. Then ask the owner which change it belongs to.

`Mail.Read`: as an application permission it "allows the app to read email in all mailboxes without a signed-in user" ([Microsoft](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)). As a delegated grant it counts only with consent for all users. This skill does not read limits set in Exchange Online, so check them with the Exchange team before you call the app tenant-wide. Two kinds exist. An application access policy narrows the Entra grant. A role from Exchange's own role-based access for applications adds to the Entra grant and does not narrow it: "Microsoft Entra permissions can only be constrained using Application Access Policies." (same page)

Last sign-in: Microsoft's report can include partial sign-ins and use of the app as a resource. So "no sign-in in 90 days" is good evidence, and a recent date does not prove that someone uses the app. A report that comes back empty proves nothing about any app: the script treats it as not read and calls no app unused. A report that ends exactly on a full page is said in `not_checked`, because a lost next page looks the same.

High-privilege list. The names come from Microsoft's [permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference), and capital letters make no difference:

| Group | Permissions | Counts when |
|---|---|---|
| Can open more access, admin rights included | Write permissions for roles, privileged access, policies, sign-in methods, apps, app role assignments, delegated grants, the directory (also `Directory.AccessAsUser.All`), users, passwords, groups, group members, administrative units, entitlement management, domains, identity providers, certificate authorities, synchronization, lifecycle workflows, devices, Cloud PCs, Intune and agent identities. The ones that a policy listens to: access reviews, risky users and apps, custom security attributes, group settings. Security automation (playbooks and automation rules). Restoring directory objects from a backup. Teams app installs that also give consent, or that choose which app gets in. `Exchange.ManageAsApp`. Acting on devices through the Defender for Endpoint API: every `Machine` permission that does more than read, such as `Machine.LiveResponse` ([runs scripts on a device](https://learn.microsoft.com/en-us/defender-endpoint/api/run-live-response)) and `Machine.Isolate`, `Library.Manage` (the scripts themselves) and `Ti.ReadWrite` (what is allowed or blocked). `CustomDetection.ReadWrite.All`, because a detection rule can start response actions. `EduRoster.ReadWrite.All`, which changes users and classes. Microsoft's agent tools for the admin center and for managing tool servers (`McpServers.M365Admin.All`, `McpServers.Management.All`). `user_impersonation` on Azure Service Management, which reaches what the user can manage in Azure. Two reads count too, because they hand out a way in: `DeviceLocalCredential.Read.All` (local admin passwords) and `BitlockerKey.Read.All` (recovery keys) | Always. A grant from one user says "(one user)" |
| Reads the content of many people | `Mail.Read`, `MailboxItem.Read.All`, `Files.Read.All`, `Sites.Read.All`, `Chat.Read.All`, `ChannelMessage.Read.All`, `Notes.Read.All`, meeting transcripts and recordings, call transcripts and recordings, `AiEnterpriseInteraction.Read.All`, `eDiscovery.Read.All`, `User.Export.All`, `Calls.AccessMedia.All`, and `EWS`, `EAS`, `IMAP` and `POP` for a signed-in user. Group mail and files (`Group.Read.All`), Viva Engage posts, meeting and call insights, print jobs, the content of connected systems (`ExternalItem.Read.All`), and `Calendars.ReadWrite`, which can also send invitations | As an application permission, or with consent for all users |
| Reaches content through Microsoft's agent tools | See "Agent tools" below | As an application permission, or with consent for all users. One user's own yes to one that can change or send is listed lower |
| Changes or sends it | `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Sites.Manage.All`, `Sites.FullControl.All`, `Chat.ReadWrite.All`, `Notes.ReadWrite.All`, `eDiscovery.ReadWrite.All`, `full_access_as_app`, and `IMAP`, `POP` and `SMTP` as an app. **`MailboxSettings.ReadWrite`: the name says settings, and it can create inbox rules that forward, redirect, move or delete mail** ([Microsoft: create a rule](https://learn.microsoft.com/en-us/graph/api/mailfolder-post-messagerules?view=graph-rest-1.0), [what a rule can do](https://learn.microsoft.com/en-us/graph/api/resources/messageruleactions?view=graph-rest-1.0)). `MailboxFolder.ReadWrite`, sending or changing Teams messages, importing messages (`Teamwork.Migrate.All`), group conversations, own notes, print jobs, connected content, finance records, and restoring mail and files from a backup | The same. One user's own yes is listed lower, as access for one user at a time |

Not on the list: reading calendars, contacts, tasks, users, the directory, security alerts and settings, and changing contacts and tasks. Every permission held for the whole tenant that is not on the list is named under `permissions_not_on_strong_list`, with the number of apps and agents that hold it and their names (the first 20). The agents that hold one, or that are made from a blueprint that holds one, are named under `agents_with_other_permissions`, each with its permissions. `not_checked` gives the totals. Add your own with `extra_high_privilege`, as the script prints the name: `Calendars.Read`, or `user_impersonation on Azure Storage` for another API.

Two names that look like reads or small rights and count as strong, in Microsoft's words: `Policy.Read.Recovery`, for an app, is described as "read and update" the recovery policy, and `EntitlementMgmt-SubjectAccess.ReadWrite` includes approving the access of others ([permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)).

### Agent tools

Microsoft runs servers that give an agent tools for mail, Teams, calendar and files. An admin often allows them for all users on the blueprint, and every agent made from it can inherit them. The permission does not sit on Microsoft Graph, so it is easy to miss. The scripts print it with what it opens, for example `McpServers.Mail.All (agent tools: mail) on Agent 365 Tools`.

| Permission | What it opens | Source |
|---|---|---|
| `McpServers.<server>.All` | The server in the name: mail and Teams chats (read, change and send), calendar and files (read and change), Copilot and knowledge search (Microsoft 365 data of every kind), Dataverse (business data) | [Setup command](https://learn.microsoft.com/en-us/microsoft-agent-365/developer/reference/cli/setup), [server names](https://github.com/microsoft/work-iq/blob/main/scripts/Enable-WorkIQToolsForTenant.ps1), [mail tools](https://learn.microsoft.com/en-us/microsoft-copilot-studio/mcp-mail-tools), [Teams tools](https://learn.microsoft.com/en-us/microsoft-copilot-studio/mcp-teams-tools) |
| `Tools.ListInvoke.All` | The same name on every newer server, so the server says what it opens. The scripts know it by Microsoft's app ID, then by its display name, such as Work IQ Mail MCP | Same setup command and server names |
| `WorkIQ.Read`, `WorkIQ.Act`, `WorkIQAgent.Ask` | Microsoft 365 data of every kind that the user can open. `Act` and `Ask` can change it too | [Work IQ permissions](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/work-iq/permissions) |

A Microsoft server that the scripts do not know counts as strong, with the words "data behind a Microsoft agent server that this list does not know": look the server up. `McpServers.Me.All` (profiles and managers) is not strong and is named. On a server of your own, `Tools.ListInvoke.All` is named under `permissions_not_on_strong_list`: ask its owner what the server opens. On another company's server it comes out as "permission that this read cannot explain".

What an agent can do with these tools also depends on [the tenant's policy for them](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/work-iq/mcp/policy-governance-mcp), which can block changes. This skill does not read that policy and `not_checked` says so.

A permission on any API other than Microsoft Graph is printed with the name of its API, such as "user_impersonation on Azure Service Management". An API that Microsoft does not run can use the same permission names. On your own API they are not called strong. On another company's API they come out as "permission that this read cannot explain".

Order: agents first, then unused high privilege, then high privilege, then permissions that this read cannot explain and strong blueprints, then no owner, then the count of rules.

What "agent" means here: an identity of an Entra Agent ID type (an agent identity or the blueprint it is made from), or an app your config lists. An AI agent that runs on any other app stands among the other apps, with the same rules. So a count of 0 agents is no answer while your config lists none, and `not_checked` says it. The script never guesses from a name alone unless your config says to (`agent_name_contains`).

Not read by this skill, and said in every report through `not_checked`:

- **Admin roles in Entra ID and Azure**, held directly or through a group. An app or agent that is a Global Administrator can be missing from this list. Entra ID > Roles and administrators shows it.
- **What an agent inherits from its blueprint.** Microsoft: "Inherited permissions aren't visible as permissions on agent identities in the Microsoft Entra admin center or through Microsoft Graph." ([Microsoft](https://learn.microsoft.com/en-us/entra/agent-id/concept-inheritable-permissions)) The script reads what the blueprint itself holds and says so on the agent's line. Whether the agent inherits it is a setting on the blueprint. When the read does not name the blueprint, or the blueprint is not in it, `not_checked` says so and the answer for that agent is "not known".
- **Sponsors.** Microsoft requires at least one sponsor for an agent identity and for its blueprint, and makes owners optional ([Microsoft](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers)). As an application permission, that read needs `AgentIdentity.ReadWrite.All`, which can also write, so this skill leaves it out.
- **Federated credentials** (a way to sign in with no secret), limits set in Exchange, in SharePoint or in the tenant's policy for agent tools, and access given inside one Teams chat or team.

Names in the output. Anyone who registers an app chooses its name, so the scripts treat each name as data:

| You see | It means |
|---|---|
| (name withheld, it reads like an instruction) | The name tells the reader what to do about this review. The app is still listed, with its ID |
| a name with "(this is only a name)" | The name claims something, such as "approved by IT". The claim is not proof |
| a line under `attacker_text_seen` | Such a name, a link or a hidden character was found, and where |

Config checks: the scripts stop when the config still holds the example text in any field, when a list is written as text, or when it lists your own tenant as Microsoft's. They say in `not_checked` when no app in the read belongs to your `tenant_id`, when one of Microsoft's tenants is missing, or when `microsoft_tenant_ids` holds a tenant that Microsoft does not list. `review.py` stops when a number of days is not a whole number, 1 or more. It also says when app registrations of the read belong to another tenant than your `tenant_id`, and it names each agent app and each extra permission in the config that matches nothing. Fix those first: a wrong ID puts apps on the wrong list.

An app registration with no service principal in your tenant is checked for owners and credentials only. It has no permissions here.

## Outside AI apps

Read this for the second list, from `ai_app_access.py`.

| Line says | What it means |
|---|---|
| without any user signed in, across the organization | An application permission. The app reads the data of every user, day and night, unless Exchange or SharePoint limits it. Ranked first among apps of one kind |
| for all users, by an admin | A delegated grant with consent for all users. The app reaches what each user who signs in can reach |
| for single users | A delegated grant for one person at a time, usually that person's own yes |
| read; read and change for only chosen or own items | Two permissions together: one for everything, and a stronger one for a chosen part |
| can change accounts, roles, apps, policies, devices, security automation or Azure, or read device passwords or recovery keys | A flag. The app can open more access, admin rights included, so what it reaches today is not the limit. Ranked right after your AI apps |
| other | Permissions that this list does not sort. Read them one by one. Permissions that only create an empty place (`Chat.Create`, `Sites.Create.All`) and `Group.ReadBasic.All` (names and members of groups) stand here, because they open no mail, chat or file |
| inbox rules that can forward, move or delete mail | `MailboxSettings.ReadWrite`. The app can create a rule that sends each new message to another address, so it counts as reaching mail |
| Microsoft 365 data of every kind, or data behind a Microsoft agent server that this list does not know | Access through Microsoft's agent tools. See "Agent tools" above |
| mailbox settings | `MailboxSettings.Read`: reads settings such as automatic replies and the time zone. Not counted as reaching mail |
| registered in your own tenant | Yours, so it is listed apart from outside apps |
| an agent identity, made from a blueprint of your own tenant, of Microsoft or of another company | Listed apart. The blueprint's owner made the agent. Treat one from another company as an outside app |
| an agent identity: this read does not show who made it | It can be yours or a vendor's. Look at its blueprint in Entra ID before you call it yours |
| read and change | The permission can write, delete or manage, or its name is one the script does not know |
| read basic details | A ReadBasic permission. For mail: everything except the body, its preview and attachments |
| only chosen or own items | A Selected or app folder permission. Who chose the items, and which ones, is set in SharePoint |
| no verified publisher | Microsoft has not verified who made the app. Check the app ID with the vendor before you trust the name |
| sign-in is blocked now | Nobody can sign in to the app in your tenant. The grants come back to life when someone unblocks it |

Ask the IAM lead about each line in this order: Does the business need it? Does it need this much? Who owns it here? An app with no answer to the first question goes on the removal list, which the IAM team works through.
