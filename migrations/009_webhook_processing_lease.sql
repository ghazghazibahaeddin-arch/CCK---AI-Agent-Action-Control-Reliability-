-- CCK (Causal Continuity Kernel) — Migration 009: Webhook Processing Lease State Machine
-- Preserves permanent immutability for all terminal webhook outcomes and DELETE operations,
-- while permitting atomic lease state transitions required by crash-safe webhook processing:
--   1. processing       -> processing (stale lease reclaim only; enforced in query)
--   2. processing       -> applied | unmatched_tenant | ignored_stale_order | ignored_unrecognized_plan | rejected_invalid_event | ignored_duplicate | failed_retryable
--   3. failed_retryable -> processing (safe retry reclaim)
-- Identity columns (dedup_key, webhook_id, event_id, event_type, occurred_at_ms) are immutable.
-- DELETE is permanently prohibited.

CREATE OR REPLACE FUNCTION cck_enforce_webhook_lease_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'CCK_IMMUTABLE_RECORD: Table % is append-only; DELETE is prohibited.', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    -- Identity columns can never be altered
    IF NEW.dedup_key IS DISTINCT FROM OLD.dedup_key
       OR NEW.webhook_id IS DISTINCT FROM OLD.webhook_id
       OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.event_type IS DISTINCT FROM OLD.event_type
       OR NEW.occurred_at_ms IS DISTINCT FROM OLD.occurred_at_ms THEN
      RAISE EXCEPTION 'CCK_IMMUTABLE_RECORD: Webhook identity fields on % cannot be modified.', TG_TABLE_NAME
        USING ERRCODE = '42501';
    END IF;

    -- Permit finalizing or stale-reclaiming an in-flight lease
    IF OLD.outcome = 'processing' THEN
      RETURN NEW;
    END IF;

    -- Permit reclaiming a retryable failed delivery
    IF OLD.outcome = 'failed_retryable' AND NEW.outcome = 'processing' THEN
      RETURN NEW;
    END IF;

    -- All terminal outcomes are permanently immutable
    RAISE EXCEPTION 'CCK_IMMUTABLE_RECORD: Terminal webhook outcome "%" on % cannot be modified.', OLD.outcome, TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_cck_webhooks_immutable ON cck_processed_webhooks;
CREATE TRIGGER trg_cck_webhooks_immutable
  BEFORE UPDATE OR DELETE ON cck_processed_webhooks
  FOR EACH ROW EXECUTE FUNCTION cck_enforce_webhook_lease_immutability();
