-- The cosigners a delegated participation requires, as a hex-encoded
-- CosignerStrategy.
ALTER TABLE round_participation ADD COLUMN cosigner_strategy TEXT;
