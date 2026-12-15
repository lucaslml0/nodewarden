-- Multi-use invite codes: one code can register multiple accounts.
-- max_uses NULL means unlimited; used_count counts successful registrations.
-- Keep in sync with the invites statements in src/services/storage-schema.ts
-- (runtime bootstrap) and bump STORAGE_SCHEMA_VERSION in src/services/storage.ts.
--
-- Legacy rows get used_count NULL from the ALTER; backfill by status:
-- still-active codes keep working with the default cap of 10 uses,
-- already-used codes stay exhausted (1/1, not resurrected), and
-- revoked/expired codes get 0/0. The IS NULL guards make reruns no-ops.

ALTER TABLE invites ADD COLUMN max_uses INTEGER;
ALTER TABLE invites ADD COLUMN used_count INTEGER;

UPDATE invites SET used_count = 0, max_uses = 10 WHERE used_count IS NULL AND status = 'active';
UPDATE invites SET used_count = 1, max_uses = 1 WHERE used_count IS NULL AND status = 'used';
UPDATE invites SET used_count = 0, max_uses = 0 WHERE used_count IS NULL;
