-- The miner fee Second pays on an offboard tx, recorded as telemetry on the
-- `wallet_commit` FALSE->TRUE transition next to `user_fee_sat`. The default
-- only fills older rows with 0.
ALTER TABLE offboards ADD COLUMN onchain_fee_sat BIGINT NOT NULL DEFAULT 0;
ALTER TABLE offboards ALTER COLUMN onchain_fee_sat DROP DEFAULT;
