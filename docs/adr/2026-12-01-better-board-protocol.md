---
status: accepted
---

# Better board protocol

The legacy board protocol was very hard for the server to implement securely.
This ADR replaces it with a new protocol that is easier to implement securely.

## Context

### What's a board

A board turns an on-chain UTXO into an Ark VTXO.

You and the server first sign an exit transaction. It spends a funding output
that does not exist yet and creates the board VTXO. Then you send bitcoin to
that funding output. Because the exit transaction is signed before any bitcoin
moves, you can always take your bitcoin back on-chain.

Two outputs matter:

```text
funding output:  A + S   or  S after expiry_height
exit output:     A + S   or  A after exit_delta
```

`A` is the user key and `S` the server key. The exit output is the VTXO. After
`expiry_height` the server can sweep the funding output alone.

### Legacy protocol

Clients on bark 0.9.0 and older use this protocol.

1. The user builds the unsigned funding transaction.
2. `request_board_cosign`: the server checks the request and returns its partial
   signature for the exit transaction.
3. The user signs and broadcasts the funding transaction and waits for
   `required_board_confirmations`.
4. `register_board_vtxo`: captaind checks the funding transaction and writes the
   VTXO. It is spendable immediately.

This protocol was hard to analyze and we kept patching it.

In October we lost money. A bug meant the server did not check that the server
pubkey a client specified was its own. After that the server had to check the
VTXOs of all other flows before it co-signed.

### Attack vectors on the server

These are attacks by a malicious user.

- **Co-signing twice.** If the server signs two different exit transactions for
  one funding output, two VTXOs exist for the same bitcoin. The attacker spends
  one VTXO in Ark and exits with the other. Only one exit can confirm, so the
  VTXO the server accepted is worth nothing and the server pays for it.
- **Denial of service.** Anyone can request a co-sign. If the server stores
  something for every request, anyone can make it store without limit.
- **Cross-domain signatures.** `S` also signs in arkoor and in rounds, under key
  sets the client picks. A signature made in another flow must not pass as a
  board signature.

  For example, a checkpoint output has the same shape as a legacy funding
  output. The legacy server refuses a funding transaction that is a known
  virtual transaction or spends a VTXO.
- **The server key as the user key.** A client that uses `S` as its own key
  makes the server sign for the key set `musig(S, S)`. The server never expects
  to be both signers, and we cannot reason about what an attacker gets from
  that.
- **A huge expiry.** A funding output with an expiry years away locks the
  server's sweep for years.

## Decision

### The ephemeral cosign key

The server makes a fresh key `S_e` for every board. **The server makes sure
`S_e` signs only once**: it keeps `S_e` in memory, signs one exit transaction
with it, and drops it. The rest of the design depends on this.

```text
funding output:  A + S_e  or  S after expiry_height
exit output:     A + S    or  A after exit_delta
```

Once `S_e` is gone nobody can sign for the funding output again. The exit
transaction the server signed is the only one that can exist. So the server
does not need to remember anything to stop a double co-sign.

The expiry clause uses `S`, which lets the server sweep after expiry. The exit
output is a normal VTXO under `S`, so a spend of it in Ark does not need `S_e`
either.

`S_e` and its secret nonce live in a server cosign session.
`start_cosign_session` opens the session and `cosign_board` uses it up. The lib
takes the session by value when the server co-signs, so after the call neither
`S_e` nor the nonce exists, and a nonce cannot sign twice.

### Denial of service

The only state the server keeps before it has agreed to anything is the open
sessions, in memory. `max_board_cosign_sessions` caps them and
`board_cosign_session_timeout` drops the old ones. A full server answers
`start_cosign_session` with `Unavailable`.

So an attacker cannot fill the disk or the memory.

### Attestations

- **Cosign attestation.** When the server co-signs the exit transaction, it
  gives bark a cosign attestation. bark returns the attestation to the server
  when it registers. This protects against cross-domain attacks, where an
  attacker tries to register a checkpoint transaction as a board.

  The attestation is opaque to bark: at most 256 bytes
  (`MAX_BOARD_COSIGN_ATTESTATION_SIZE`) that bark stores and returns
  unchanged. The server chooses how to build it, as long as bark cannot forge
  it. Today it is a signature with `S` over the funding outpoint, under a
  tagged hash only the board flow uses.
- **Register attestation.** The user signs the funding outpoint and its blinded
  mailbox id with `A`. Only the board owner can choose on which mailbox the
  server announces the VTXO.

### The server key is never a client key

An honest client never uses `S` as its own key, but an attacker can. For
example, a client on the new protocol can use `S` as its user key. Its funding
output `musig(S, S_e)` then has the same script as a legacy funding output with
user key `S_e`, and the client can register it through the legacy protocol.

We refuse the server key as a client key in every flow: the board user key, the
board cosign key, arkoor outputs, round leaves, mailbox ids, the claim pubkey
and the recovery xpub.

### Policy checks at co-sign

The server checks the expiry against its VTXO lifetime before it signs, with
the fee, the minimum and maximum amount and the exit delta.

The fee is checked at co-sign only. The server's signature proves it accepted
the fee, so a fee change between co-sign and register does not refuse the
board.

### Flow

1. `start_cosign_session`: the server makes a session and returns `S_e` and its
   public nonce.
2. The user builds the unsigned funding transaction that pays to the funding
   output.
3. `cosign_board`: the user sends the board, the unsigned funding transaction
   and its partial signature. The server takes the session out first, so a
   refused request uses it up too. It checks the board, the funding inputs, the
   blocklist and its policy. It returns the exit signature and the cosign
   attestation. It stores nothing.
4. The user builds the VTXO, then signs and broadcasts the funding transaction.
5. `register_board`: the user sends the board, the signed funding transaction,
   the exit signature, the cosign attestation, its blinded mailbox id and the
   register attestation. The server checks them and stores a `board` row once
   its node sees the funding transaction with `board_register_confirmations`.
   It answers whether it trusts the board, and once the funding transaction
   confirmed, the height at which it expects to. A second registration returns
   without new bitcoind lookups. bark registers on every sync until the server
   trusts the board.
6. The server creates the VTXO once the funding transaction has
   `board_trust_confirmations`, and posts a `BoardVtxoCreated` message to the
   user's mailbox. See ADR 2026-12-01-watchmand-creates-board-vtxos.

If its node does not have the funding transaction yet, the server submits the
signed one, so the registration does not wait for the transaction to relay from
the user's node.

`board_register_confirmations` defaults to 0: the mempool. An operator can raise
it during an attack.

Rows in `board` are never deleted.

## Considered options

- **Keep the legacy protocol and store one board per funding output.** The
  server must remember every co-sign and check the VTXOs of other flows. The
  protocol stays hard to analyze.
- **Store the cosign sessions in the database.** Anyone can open a session, so
  anyone can make the server store without limit.

## Consequences

- **Send bitcoin to the funding address only once the exit transaction is
  signed and stored.** The cosign session takes up to 10 minutes. After that
  you can take as long as you need to sign the funding transaction. For
  example, a multisig hardware wallet builds the PSBT from its descriptor
  immediately and signs it later.
- **A fee bump with RBF is a new board.** The exit transaction spends the
  funding txid. To replace the funding transaction, start a new board and
  request a new funding transaction.
- **A funding address funds one board.** A second payment to the same address
  has no exit transaction. It stays locked until the server sweeps it after
  `expiry_height`.
- **An attacker can make boarding unavailable.** It can keep the session pool
  full. We accept this: it costs availability, not money or storage. Operators
  must rate-limit `start_cosign_session`. See
  `contrib/docs/captaind-deployment.md`.
- **A deep reorg can cost the server the board amount.** A reorg deeper than
  `board_trust_confirmations` can remove the funding transaction of a board
  that already has its VTXO. The VTXO stays spendable, and the server loses the
  board amount if the funding is then double-spent. The operator sets
  `board_trust_confirmations` deep enough that such a reorg is not expected.
- **The board VTXO is spendable at the trust depth.** The server lets you spend
  the VTXO once the funding transaction has `board_trust_confirmations`, 3 by
  default. The protocol announces neither confirmation number, so we can move
  to a risk-based approach later: for example, trust a small board after one
  confirmation and require four for a large one.
- **The legacy endpoints are deprecated.** We will remove them later.
