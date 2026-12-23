-- CCK (Causal Continuity Kernel) — Migration 007: Verified Effect Contracts Metadata
-- Adds additive JSONB metadata columns to cck_contracts and cck_contract_executions
-- to preserve contract versioning, EffectFootprint, Conformance Reports, and execution history/verification metadata.

ALTER TABLE cck_contracts
  ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE cck_contract_executions
  ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
