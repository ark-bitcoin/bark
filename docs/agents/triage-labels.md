# Triage roles

The skills speak in terms of canonical triage roles. In Linear, state roles map to **statuses**, not labels. Category roles map to labels.

## State roles

| Role in mattpocock/skills | In Linear (team ENG)                          | Meaning                                  |
| ------------------------- | --------------------------------------------- | ---------------------------------------- |
| `needs-triage`            | status `Triage`                               | Maintainer needs to evaluate this issue  |
| `needs-info`              | status `Triage` + label `needs-requirements`  | Waiting on reporter for more information |
| `ready-for-agent`         | status `Todo` or `Backlog` + label `agent`    | Fully specified, ready for an AFK agent  |
| `ready-for-human`         | status `Todo` or `Backlog`, no `agent` label  | Requires human implementation            |
| `wontfix`                 | status `Canceled` (`Duplicate` for duplicates) | Will not be actioned                     |

`Todo` means accepted and scheduled. `Backlog` means accepted but not scheduled. Ask the maintainer which one when it is not clear.

When `needs-info` goes back to `needs-triage`, remove the `needs-requirements` label.

## Category roles

| Role in mattpocock/skills | Label in Linear              |
| ------------------------- | ---------------------------- |
| `bug`                     | `bug`                        |
| `enhancement`             | `feature` or `improvement`   |

Use `feature` for new behaviour and `improvement` for changes to existing behaviour.
