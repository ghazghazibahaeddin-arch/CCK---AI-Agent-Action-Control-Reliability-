-- CCK (Causal Continuity Kernel) — Migration 006: Causal Action Integrity Engine
-- Adds additive schema support for:
-- 1. Versioned Causal Facts (source_event_id, source_sequence, event_time, previous_version, evidence_ids, evidence_hashes, provenance, conflict_status, invalidation_reason)
-- 2. Pinned Dependency Versions & Evidence Hashes
-- 3. Action-Bound Human Approvals (digests, bound fact/evidence refs, expiry, SoD, single-use consumption & invalidation statuses)
-- 4. Decision Receipt Certificate References & Historical Causal Snapshots

-- 1. Upgrade cck_facts for Versioned Causal State Graph
ALTER TABLE cck_facts
  ADD COLUMN IF NOT EXISTS source_event_id TEXT,
  ADD COLUMN IF NOT EXISTS source_sequence BIGINT,
  ADD COLUMN IF NOT EXISTS event_time TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS previous_version INTEGER,
  ADD COLUMN IF NOT EXISTS evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS evidence_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS provenance JSONB,
  ADD COLUMN IF NOT EXISTS conflict_status TEXT,
  ADD COLUMN IF NOT EXISTS invalidation_reason TEXT,
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_cck_facts_source_event
  ON cck_facts (tenant_id, entity_id, field_name, source_event_id)
  WHERE source_event_id IS NOT NULL;

-- 2. Upgrade cck_dependencies for pinned fact/evidence continuity
ALTER TABLE cck_dependencies
  ADD COLUMN IF NOT EXISTS pinned_fact_version INTEGER,
  ADD COLUMN IF NOT EXISTS dependency_version INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS required_evidence_hashes JSONB NOT NULL DEFAULT '[]'::jsonb;

-- 3. Upgrade cck_pending_approvals status constraint and action-bound metadata
DO $$
DECLARE
  con_name TEXT;
BEGIN
  FOR con_name IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_class t ON c.conrelid = t.oid
    WHERE t.relname = 'cck_pending_approvals'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%status%'
  LOOP
    EXECUTE format('ALTER TABLE cck_pending_approvals DROP CONSTRAINT %I', con_name);
  END LOOP;

  ALTER TABLE cck_pending_approvals
    ADD CONSTRAINT cck_pending_approvals_status_check
    CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'INVALIDATED', 'EXPIRED', 'CONSUMED'));
END;
$$;

ALTER TABLE cck_pending_approvals
  ADD COLUMN IF NOT EXISTS entity_id TEXT,
  ADD COLUMN IF NOT EXISTS parameters JSONB,
  ADD COLUMN IF NOT EXISTS amount_usd DOUBLE PRECISION,
  ADD COLUMN IF NOT EXISTS destination TEXT,
  ADD COLUMN IF NOT EXISTS action_digest TEXT,
  ADD COLUMN IF NOT EXISTS approval_digest TEXT,
  ADD COLUMN IF NOT EXISTS fact_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS policy_version_digest TEXT,
  ADD COLUMN IF NOT EXISTS contract_id TEXT,
  ADD COLUMN IF NOT EXISTS contract_version TEXT,
  ADD COLUMN IF NOT EXISTS delegation_id TEXT,
  ADD COLUMN IF NOT EXISTS delegation_chain JSONB,
  ADD COLUMN IF NOT EXISTS dependency_graph_version INTEGER,
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS authorized_approver_role TEXT,
  ADD COLUMN IF NOT EXISTS authorized_approver_user_id TEXT,
  ADD COLUMN IF NOT EXISTS requested_by_user_id TEXT,
  ADD COLUMN IF NOT EXISTS requested_by_username TEXT,
  ADD COLUMN IF NOT EXISTS enforce_distinct_approver BOOLEAN,
  ADD COLUMN IF NOT EXISTS reviewer_user_id TEXT,
  ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS invalidated_reason TEXT,
  ADD COLUMN IF NOT EXISTS invalidated_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS consumed_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS consumed_execution_id TEXT;

CREATE INDEX IF NOT EXISTS idx_cck_approvals_digest
  ON cck_pending_approvals (tenant_id, action_digest)
  WHERE action_digest IS NOT NULL;

-- 4. Additive nullable metadata on append-only cck_receipts (triggers untouched)
ALTER TABLE cck_receipts
  ADD COLUMN IF NOT EXISTS certificate_ref JSONB,
  ADD COLUMN IF NOT EXISTS historical_snapshot JSONB;
