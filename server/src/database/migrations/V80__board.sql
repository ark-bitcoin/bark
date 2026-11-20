-- The legacy board endpoints keep using this table until old clients are gone.
ALTER TABLE board_exit RENAME TO board_legacy;
ALTER TABLE board_legacy RENAME CONSTRAINT board_exit_pkey TO board_legacy_pkey;

-- A registered board. Rows are never deleted.
--
-- Outpoints, keys, signatures and mailbox ids are stored as bytes in their
-- protocol encoding, not as hex.
CREATE TABLE board (
	id                    BIGSERIAL PRIMARY KEY,
	funding_outpoint      BYTEA NOT NULL UNIQUE,
	unsigned_funding_tx   BYTEA NOT NULL,
	user_pubkey           BYTEA NOT NULL,
	ephemeral_server_pubkey         BYTEA NOT NULL,
	expiry_height         INTEGER NOT NULL,
	exit_delta            INTEGER NOT NULL,
	vtxo_amount_sat       BIGINT NOT NULL,
	exit_sig              BYTEA NOT NULL,
	cosign_attestation    BYTEA NOT NULL,
	blinded_mailbox_id    BYTEA NOT NULL,
	unblinded_mailbox_id  BYTEA NOT NULL,
	register_attestation  BYTEA NOT NULL,
	-- Confirmations the funding tx needs before the board vtxo is created.
	trust_confirmations   INTEGER NOT NULL,
	-- Set by watchmand when it sees the funding tx confirm, cleared on a reorg.
	funding_confirmed_height INTEGER,
	-- Set once watchmand asked bitcoind for the funding height of a new board.
	funding_looked_up_at  TIMESTAMPTZ,
	created_at            TIMESTAMPTZ NOT NULL,
	vtxo_created_at       TIMESTAMPTZ,
	-- The user exited before the server trusted the funding. The board never
	-- gets a vtxo.
	funding_spent_at      TIMESTAMPTZ,

	CONSTRAINT board_outcome_ck
		CHECK (vtxo_created_at IS NULL OR funding_spent_at IS NULL),
	CONSTRAINT board_vtxo_funding_height_ck
		CHECK (vtxo_created_at IS NULL OR funding_confirmed_height IS NOT NULL)
);

CREATE INDEX board_pending_ix ON board (funding_confirmed_height)
	WHERE vtxo_created_at IS NULL AND funding_spent_at IS NULL;

ALTER TYPE mailbox_type ADD VALUE 'board-vtxo-created';
