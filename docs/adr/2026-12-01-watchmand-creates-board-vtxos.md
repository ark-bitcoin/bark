---
status: accepted
---

# watchmand creates the board VTXOs

watchmand syncs the chain, so watchmand creates the board VTXOs. This is
simpler than captaind creating them.

## Context

For arkoor, captaind creates the output VTXOs when it co-signs, and only then
gives them to the user. A VTXO cannot be on-chain before the server knows it.

A board is different. The user controls the funding transaction, so its
on-chain events race with the server. It can confirm before the user registers,
and the user can even spend it with the exit transaction before the server
trusts it.

watchmand keeps these invariants, for its sync height `t`:

- a VTXO's confirmed height is set if its txid confirmed at a height `<= t`
- a VTXO's spent height is set if its outpoint was spent at a height `<= t`

A writer that does not know `t` cannot fill these in correctly. It can insert a
VTXO that watchmand never reacts to, and the server can lose money on a VTXO
that watchmand does not watch. captaind does not know `t`.

## Decision

watchmand creates the board VTXO once the funding transaction has
`board_trust_confirmations`, in the same database transaction as its frontier
entry. captaind only stores the registration.

## Consequences

- After watchmand writes the board VTXO, it calls `NotifyMailbox` on captaind,
  so a subscribed client hears about the VTXO immediately. This call is best
  effort. If captaind is down, the client sees the VTXO on its next mailbox
  read.
