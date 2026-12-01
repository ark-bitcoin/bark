# Issue tracker: Linear

Issues for this repo live in Linear, team **ENG** (Engineering). Use the Linear MCP tools for all operations. Merge requests live on GitLab (`glab mr ...`).

The ENG team also tracks work for other parts of the stack. Use the component labels (`bark`, `server`, `barkd`, `bark-wallet`, `lightning`, ...) to scope a query to this repo when needed.

## Conventions

- **Create an issue**: `save_issue` with `team: "ENG"`. New issues start in status `Triage`.
- **Read an issue**: `get_issue` with the identifier (e.g. `ENG-900`), then `list_comments` for the discussion. `get_issue` does not return comments.
- **List issues**: `list_issues` with `team: "ENG"` and filters for `state`, `label`, `assignee` or `query`.
- **Comment on an issue**: `save_comment`.
- **Change status**: `save_issue` with `id` and `state`.
- **Apply / remove labels**: `save_issue` with `addLabels` / `removeLabels`. Never pass `labels`, it replaces the full label set.
- **Close**: set status `Done`, `Canceled` or `Duplicate`. Post the explanation as a comment first.
- **Branch names**: include the lowercase identifier, e.g. `erik/eng-900-better-board-protocol`.

## Merge requests as a triage surface

**MRs as a request surface: no.** _(Set to `yes` if this repo treats external merge requests as feature requests; `/triage` reads this flag.)_

## When a skill says "publish to the issue tracker"

Create a Linear issue in team ENG with status `Triage`.

## When a skill says "fetch the relevant ticket"

Run `get_issue` and `list_comments` on the identifier.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a parent issue with **sub-issues** as tickets.

- **Map**: a single ENG issue holding the Notes / Decisions-so-far / Fog body, labelled `wayfinder:map`.
- **Child ticket**: a sub-issue of the map (`save_issue` with `parentId`), labelled `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`).
- **Blocking**: Linear's native "blocked by" relation. A ticket is unblocked when every blocker is `Done`, `Canceled` or `Duplicate`.
- **Frontier query**: `list_issues` on the map's sub-issues, drop any with an open blocker or an assignee; first in map order wins.
- **Claim**: `save_issue` with `assignee: "me"` and status `In Progress`, the session's first write.
- **Resolve**: `save_comment` with the answer, set status `Done`, then append a context pointer (gist + link) to the map's Decisions-so-far.
