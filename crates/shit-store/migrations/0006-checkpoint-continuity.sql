-- Folder checkpoint records now carry end metadata for projected undo.
CREATE INDEX events_pending_checkpoint ON events (session, seq)
    WHERE discriminant = 'FolderCheckpointPending';
INSERT INTO schema_version (version) VALUES (6);
