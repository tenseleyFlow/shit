-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The command row must remember its checkpoint obligation even if an event insert fails.
BEGIN;
ALTER TABLE commands ADD COLUMN folder_checkpoint_required INTEGER NOT NULL DEFAULT 0;
INSERT INTO schema_version (version) VALUES (7);
COMMIT;
