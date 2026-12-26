# What the evidence can and cannot say

Read this at step 6. These are our rules. Okta does not set them.

- The claim is "no Okta sign-in in the window". It is never "unused". A user can reach some apps without Okta, and Okta keeps 90 days of logs.
- Apps with a sign-on mode outside `sso_sign_on_modes` (for example password vaulting, bookmarks, basic auth, provisioning only) show as "usage not visible in Okta". The script never puts them on the not-seen list. Verify in your tenant whether your vaulted apps write SSO events.
- The script checks the date of each sign-in. An event outside the window does not count, also when it is in `logs.json`.
- An assignment created inside the window is not judged. The user may not have needed it yet.
- A deprovisioned or suspended user with an assignment is always an exception, whatever the sign-in data says.
- An assignment through a group shows the group. The owner removes the group, or the person from the group, not the app assignment.
- The owner is the manager (`managerId`, then a `manager` field that is an email), then the app owner in config. `managerId` can hold the manager's Okta ID or login: the script tries both. If a login fits two people, it says so and names no owner. A person is never the owner of their own access: when a field holds the user's own ID, login or email, the script goes to the next owner on record. With neither a manager nor an app owner, `owner_key` is null and the item goes to the IAM lead. "No manager" is added to an item that is already an exception. On its own it is not an access problem.
- Access far wider than peers is out of v1: it needs a peer model.
- An app in `high_privilege_apps` makes its items `privilege: high`. The IAM lead follows up when an owner of one does not answer.

| Rule | Fires when |
|---|---|
| Leftover access | User status `DEPROVISIONED` or `SUSPENDED`, assignment still there |
| No Okta sign-in in the window | SSO-mode app, no successful `user.authentication.sso` event in the window, assigned before the window |
| No manager | Added to an exception when no owner can be found, or the only owner on record is the user |
| Manager login fits more than one person | Added to an exception in place of "No manager". The IAM lead picks the owner |
