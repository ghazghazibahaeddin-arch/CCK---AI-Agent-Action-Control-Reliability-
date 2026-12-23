-- CCK (Causal Continuity Kernel) — Migration 008: Viral Product Experiences
-- Adds indexing and metadata support on cck_collection_records for:
--   - playgroundShares & playgroundTestPacks (Action Playground)
--   - githubConnections, githubImpactReports, githubImpactShares (GitHub Change Impact)
--   - causalRooms, causalRoomEvents (Cross-Company Causal Room)
--   - activationEvents (Real Product-Led Activation Telemetry)

CREATE INDEX IF NOT EXISTS idx_cck_collection_playground_shares
  ON cck_collection_records (collection_name, record_id)
  WHERE collection_name IN ('playgroundShares', 'playgroundTestPacks');

CREATE INDEX IF NOT EXISTS idx_cck_collection_github_impact
  ON cck_collection_records (collection_name, tenant_id, updated_at DESC)
  WHERE collection_name IN ('githubConnections', 'githubImpactReports', 'githubImpactShares');

CREATE INDEX IF NOT EXISTS idx_cck_collection_causal_rooms
  ON cck_collection_records (collection_name, tenant_id, updated_at DESC)
  WHERE collection_name IN ('causalRooms', 'causalRoomEvents', 'activationEvents');
