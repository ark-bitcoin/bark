# Bark

Bark is Second's implementation of the Ark protocol: a client wallet (bark) and the Ark server (captaind).

## Language

### VTXO lifecycle

**VTXO**:
An off-chain bitcoin output that its owner can take on-chain without the Ark server, through a chain of pre-signed transactions back to an on-chain funding output.
_Avoid_: create, mint (name the process instead: board, refresh, arkoor, issue)

**board**:
A VTXO funded by the user's own on-chain transaction and co-signed by the Ark server.
_Avoid_: onboard, mint

**refresh**:
The user forfeits VTXOs in a round and receives new VTXOs with a later expiry.

**offboard**:
The user forfeits VTXOs and the Ark server pays the same value to an on-chain address in one atomic step.

**arkoor**:
An out-of-round payment: the Ark server co-signs a transaction that spends VTXOs into new VTXOs right away.
_Avoid_: OOR

**forfeit**:
A transaction where a user gives up a VTXO and receives something else in the same atomic step, such as a new VTXO or on-chain bitcoin.
_Avoid_: confiscate (say "broadcast the forfeit")

**checkpoint**:
An intermediate transaction between an arkoor input and its outputs. After expiry, its output returns to the Ark server.

**HTLC VTXO**:
A VTXO locked by an HTLC clause: a payment hash and a timeout. Used for lightning payments and swaps.
_Avoid_: leg

**payer**:
The party of an HTLC between two users that pays for the preimage. The payer creates the HTLC and takes the refund after the HTLC expiry if nobody claims it.
_Avoid_: refund party, funding party

**claimer**:
The party of an HTLC between two users that knows the preimage and reveals it to claim the HTLC.
_Avoid_: claim party

**expiry**:
The block height after which the Ark server can sweep a VTXO. The user must refresh before it.

**sweep**:
The Ark server takes back the bitcoin of expired VTXOs on-chain.

**connector**:
An output of the offboard transaction that the forfeit also spends. The forfeit is only valid if the offboard transaction is on-chain.

### Rounds

**round**:
A session run by the Ark server at regular intervals, in which users forfeit VTXOs and receive new VTXOs funded by one shared on-chain transaction.
_Avoid_: round for background-loop cycles (say "tick")

### Exits

**emergency exit**:
The user broadcasts the pre-signed transactions of a VTXO and claims it on-chain. It is unilateral: the Ark server does not take part.
_Avoid_: unilateral exit (for the user action)

**exit delta**:
A timelock on the last emergency exit transaction. The user can only claim the bitcoin after this many blocks have confirmed on top of it.

### Server components

**Ark server**:
The service that co-signs VTXOs and runs rounds. It is a party to every VTXO.
_Avoid_: ASP

**vtxopool**:
A stock of VTXOs the Ark server owns, used to pay users without waiting for a round.

**issue**:
The Ark server funds new vtxopool VTXOs with an on-chain transaction from its own wallet.
_Avoid_: mint

**watchman**:
An Ark server process that watches the chain for emergency exits, broadcasts forfeits, and sweeps expired outputs.

**mailbox**:
An Ark server feature that tells a wallet about incoming arkoor payments, lightning events and recovery data.

### Wallet

**movement**:
An entry in the wallet history: one change to the wallet's VTXOs or balance, caused by one action.

**recover**:
A wallet restores its VTXOs from its seed phrase.
_Avoid_: recover for retry or failure handling (say "is robust")
