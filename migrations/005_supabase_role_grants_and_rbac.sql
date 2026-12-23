-- CCK (Causal Continuity Kernel) — Migration 005: Managed Supabase Role Grants & Full 12-Role RBAC Constraint
-- 1. Updates cck_users.role CHECK constraint to allow all CCK server-side RBAC roles.
-- 2. Grants cck_app_runtime membership to CURRENT_USER (needed on PostgreSQL 15/16/17 managed Supabase instances
--    before activating SET LOCAL ROLE cck_app_runtime).

DO $$
DECLARE
  con_name TEXT;
BEGIN
  FOR con_name IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_class t ON c.conrelid = t.oid
    WHERE t.relname = 'cck_users'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%role%'
  LOOP
    EXECUTE format('ALTER TABLE cck_users DROP CONSTRAINT %I', con_name);
  END LOOP;

  ALTER TABLE cck_users
    ADD CONSTRAINT cck_users_role_check
    CHECK (
      role IN (
        'org_owner',
        'admin',
        'supervisor',
        'security_admin',
        'approver',
        'developer',
        'operator',
        'billing_admin',
        'auditor',
        'viewer',
        'agent_principal',
        'agent'
      )
    );
END;
$$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cck_app_runtime') THEN
    EXECUTE format('GRANT cck_app_runtime TO %I', current_user);
  END IF;
EXCEPTION
  WHEN insufficient_privilege THEN
    NULL;
END;
$$;
