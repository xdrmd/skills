# Exception rules

Read this at step 6. These are our rules, not Microsoft's. The IAM lead can change the thresholds in config.

| Rule | Fires when | Why it matters |
|---|---|---|
| High-privilege permission granted and not used | A high-privilege permission and no sign-in in the unused window | The best target: power with no one watching it. Ranked first |
| High-privilege permission | The identity holds a permission on the list below | One stolen secret gives tenant-scale reach |
| No owner | The app and its service principal have no owner | Nobody can say keep or remove |
| Every owner is disabled or gone | Each user owner is disabled or deleted | The same, but it looks owned |
| Credential | A secret or certificate with no end date, a lifetime over the limit (default 365 days), or an age over the limit while still valid | Long-lived secrets leak and stay useful |
| No sign-in in the window | Last sign-in older than the unused window (default 90 days), or never and created before the window | Unused access is risk with no benefit |

Not exceptions: Microsoft first-party apps (skipped), disabled service principals with no other rule, expired credentials. Managed identities get no owner rule: their Azure resource owns them.

High-privilege list (Microsoft Graph): `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `Directory.ReadWrite.All`, `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Sites.FullControl.All`, `User.ReadWrite.All`, `Group.ReadWrite.All`, `GroupMember.ReadWrite.All`, `DelegatedPermissionGrant.ReadWrite.All`, `Policy.ReadWrite.ConditionalAccess`, `UserAuthenticationMethod.ReadWrite.All`. Add your own with `extra_high_privilege`.

Order: agents first, then unused high privilege, then high privilege, then no owner, then the count of rules.

What "agent" means here: an identity of the Entra Agent ID type, or an app your config lists. The script never guesses from a name alone unless your config says to (`agent_name_contains`).
