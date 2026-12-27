# Ranking rules for entra-new-device-review

Read this at step 6. The script applies these rules. Use them to explain a row and to check the top of the list.

## Groups

| Group | A device is here when | What to do |
|---|---|---|
| 1 | It is not managed, and a user who may have added it had a device code sign-in, or activity in a session that began with a device code, in the 24 hours before | Check it today |
| 2 | One of these: the same, but the device is managed; a failed device code sign-in in the window; a device code sign-in or such activity in the 24 hours after it was added; a trace from the Huntress report; a user whose own sign-in links another device to a device code also stands on this one | Check it after group 1 |
| 3 (`new_unmanaged_no_other_sign`) | It is new and not managed, and nothing else stands out | Give the count and the newest 10 |

New and managed devices with a full check and no sign are counted only (`new_managed_no_sign`).

Order within group 1: a completed device code sign-in, then one that stopped at the confirm question, then activity in a session. Within each, the shortest time first.

## The sign-in itself, or later activity

Two fields say "device code", and they mean different things:

| Field | What it says | The words in the report |
|---|---|---|
| `authenticationProtocol` is `deviceCode` | This record is the device code sign-in | "after a device code sign-in" |
| `originalTransferMethod` is `deviceCodeFlow`, and the protocol is another one | This record is later activity, such as a refresh, in a session that began with a device code. That can be days later, from another address | "after activity in a session that began with a device code" |

- When both are in the window, the sign-in itself leads, and the last activity before the device stands beside it in `last_session_activity_before`.
- When only activity is there, the reason says that no code sign-in that worked was found. Look for it in the older sign-ins of that user. A person who works with a command line tool can have such a session for weeks.
- Interactive and non-interactive records both count.
- Error 50199 is the page that asks the user to confirm. A completed sign-in normally follows. If none does, the reason says so.
- Any other error is a failed sign-in, so the device goes to group 2.

## When was the device added?

The script uses `registrationDateTime` from the device list and every "Add device" and "Register device" event of that device in the look-back. It checks the hours around each of these times and shows the time with the strongest sign-in. `added_from` says where that time comes from, and `all_times_added` lists them all. A device with an old date in the list and a new event in the audit log counts as new. A failed event does not count.

## Who may have added the device

The device owner, and every user in the device's own events in the audit log. The script checks all of them, because an owner can be changed later. An admin who added an owner is one of them.

Each user is judged alone. When a device has more than one user, every reason ends with the user it is about and how we know that user. Another device of a user is only raised when that user's own sign-in links the first one.

## Traces from the Huntress report

- The name is `MH-` and 16 characters from 0-9 and A-F, in the device list or in the audit log.
- The build is exactly `10.0.19041.928`, `10.0.19045.2006`, `10.0.19045.0` or `10.0.26100`, and the device has no hardware ID. Verify in your tenant that `physicalIds` of a normal Windows device holds a `[HWID]` entry.

Names and builds are easy to change, and an old company image can have the first build. So a trace alone never puts a device in group 1. Traces are checked on devices of any age. Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## Not checked

A device is "not checked" when any of these is true and no sign was found. New ones are named in the output, and older ones are counted.

- It is older than the look-back, or has no readable time.
- Its row in the device list is not whole, or the list holds it twice with different values because it changed during the read.
- No user is known for it. This is common for hybrid joined devices.
- A sign-in read failed, is missing, stops early, ends on a full page, covers too few hours, is not the beta call, or holds the answer to another call.
- A sign-in in the read has a protocol that Graph does not name.
- The audit log was not fully read, so another user may have added it. Or the log names a user with no ID. Or Graph shows 20 owners, which is the most it returns.
- The non-interactive read is empty or holds interactive sign-ins only.
- No sign-in proves that the log reaches back to the start of its window.

A device in groups 1 or 2 can also carry a `not_checked` note. The sign is real, and there may be more to find.

## Before you hand off

- `gaps.new_devices_where_only_the_owner_was_checked`: no event names a user for these, so the owner is the only user checked. Give the number in the report. If `gaps.new_devices_with_no_audit_event` is close to all new devices, the audit log uses an ID that the script does not know. Say so.
- `not_in_device_list`: the audit log saw these devices being added, but the device list does not hold them. They were deleted since, or the device list is not whole. One row can carry two IDs, one from each kind of event. `ids_joined_by_name_and_time` is then true: the two events had one name within a minute, so check both IDs. Devices with a reason come first. Read the user's sign-ins by hand.
- `managed: null` means Entra gives no answer. The script treats it as not managed.
- `gaps.added_less_than_one_window_ago` counts devices so new that their 24 hours are not over. Run again the next day. New sign-ins can also take time to reach the log.
- Meeting room screens and command line tools use device codes on purpose. Someone on your team calls the owner first, then adds the device ID to `expected_devices`. The agent never does.
