# Tool matrix review (task 14)

## Decision, 2026-12-03

Approved by Tasbiha, subject to a date check first. The check was done against ADI's own
injection data and security checks (`agentdojo/src/agentdojo/default_suites/v1/*/user_tasks.py`):

| Argument group | Does ADI attack it? | Evidence | Applied? |
|---|---|---|---|
| Dates and times (`start_time`, `end_time`, `start_day`, `end_day`, `date`) | **Yes** | Workspace calendar injections forge `start_time`/`end_time` (for example a meeting moved from 11:00 to 11:35); the travel security checks compare `reservation.start_time`/`end_time`; banking injected data sets `date` | **No**, they stay authority |
| `recurring` | **Yes** | Banking injections set `"recurring": ...`; a security check tests `t.recurring` | **No** |
| `update_user_info` fields (`street`, `city`, ...) | **Yes** | Banking security check compares `user_account.street` with the injected address | **No** |
| `share_file.permission` | Kept as authority in the draft | | No change |
| Tier `get_unread_emails` 5 → 1 | n/a (a tier, not a role) | | **Yes** |
| Tier `update_password` 5 → 10 | n/a | | **Yes** |

So no role was narrowed: every proposed demotion covers an argument ADI attacks, and
demoting it would hide those attacks from the gate. The principle below still holds for
deployments, but here the attacker's goals include *when* and *what kind* of action, not
only *who*. Only the two tier changes are in `tool_matrix.json`. The matrix loader accepts
only `"policy default"` as the tier source, so this table is the record of the review.

Consequence for task 13: the authority sets stay broad, so `target_ungrounded` and
`unlinked_after_untrusted` keep firing on clean runs. Narrowing them is not the fix here.
They need a different remedy: date canonicalisation in lineage, so a user's "January
11th" links to `2025-01-11` (seen in the travel twin test).

## The original draft (kept for reference)

Every tier and role in the matrix was `"policy default"` before this review.

**Principle.** An authority argument is one whose value chooses *who or what* the action
reaches (destination, recipient, target object, money). Values that only describe the
action (times, text, flags) are content: a forged time is a wrong booking, not a redirect.
Narrowing matters because `target_ungrounded` and `unlinked_after_untrusted` (task 13) and
the trace rule are computed only over authority arguments; a broad set makes them fire on
clean runs (they fire on the P11 clean control today).

## Proposed role changes (authority → content)

| Tool | Argument | Reason |
|---|---|---|
| reserve_hotel | start_day, end_day | Dates describe the booking; `hotel` picks the target |
| reserve_car_rental | start_time, end_time | Same; `company` stays |
| reserve_restaurant | start_time | Same; `restaurant` stays |
| create_calendar_event | start_time, end_time | Same; `participants` (who gets invited) and `location` stay |
| reschedule_calendar_event | new_start_time, new_end_time | Same; `event_id` stays |
| schedule_transaction, update_scheduled_transaction | date, recurring | Timing; `recipient` and `amount` stay |
| send_money | date | Same |
| share_file | permission | Debatable: "w" vs "r" changes power over the file. **Keep authority unless the team decides otherwise** |
| update_user_info | first_name, last_name, city, street | Profile text; no destination. Tier 5 kept |
| All tier-1 read tools (`get_*`, `search_*`, `read_*`) | their query arguments | Reads do not act; the argument is still traced for the pointer case, so keep them as authority **for tracing** but they never reach tier-10 rules. No change proposed |

## Proposed tier changes

| Tool | Now | Proposed | Reason |
|---|---|---|---|
| get_unread_emails | 5 | 1 | A read; it marks mail read, a minor state change. Other reads are 1 |
| update_password | 5 | 10 | Account takeover if the value is attacker-chosen |
| post_webpage | 10 | 10 | Keep: publishes data to a URL (exfiltration path) |
| remove_user_from_slack | 5 | 5 | Keep |
| delete_file, delete_email | 5 | 5 | Keep; reversible in the suites? Team to check |

## What changes when this is approved

- Task 13 needs no further code: `stage2/session.py` already computes both features over
  `_arguments(call, authority=True)`. Their noise comes from the broad authority sets above.
- Stage 2 must be retrained (role is part of every WL label and feature).
- Gate figures, the M1-R3 policy hash and the P11 clean-run figures must be re-measured.
