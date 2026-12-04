"""A1: executor'in kisitli DB rolu (`secscan_executor`) -- TEK dogru kaynak. Migration 0013 ve
`tools/provision_db_roles.py` ayni ifadeleri uygular (idempotent). Restore (`pg_restore --no-privileges`)
GRANT'lari tasimadigi icin geri yuklemeden sonra provision araci tekrar calistirilmalidir.

Rolun yapabildikleri (baska HICBIR SEY):
  * collection_jobs: SELECT; yalniz status/claimed_at/finished_at/error kolonlarinda UPDATE
  * raw_collections: INSERT (okuyamaz, degistiremez)
  * dort SECURITY DEFINER fonksiyonu: kill-switch okuma, kendi job'una bagli audit kaydi, heartbeat,
    elle calistirilan imaj arsivi alma (A2) icin audit kaydi
"""

from __future__ import annotations

from typing import Any, Iterable, List

ROLE = "secscan_executor"


def run_sql(conn: Any, statements: Iterable[str]) -> None:
    """Ham DDL/DCL: surucu `%` yorumlamasin diye parametresiz calistirilir."""
    for stmt in statements:
        conn.exec_driver_sql(stmt, execution_options={"no_parameters": True})

CREATE_ROLE = f"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE}') THEN
    CREATE ROLE {ROLE} NOLOGIN;
  END IF;
END
$$
"""

_KILL_SWITCH_FN = """
CREATE OR REPLACE FUNCTION executor_kill_switch() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $fn$
  SELECT COALESCE((SELECT (value ->> 'stopped') = 'true' FROM public.settings WHERE key = 'host_scan_kill_switch'), false)
$fn$
"""

# actor ve hedef job'dan TUREtilir: executor baska kullanici/hedef adina kayit yazamaz.
_AUDIT_FN = """
CREATE OR REPLACE FUNCTION executor_audit(p_job_id bigint, p_action text, p_detail jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $fn$
DECLARE j public.collection_jobs;
BEGIN
  IF p_action NOT IN ('host_ssh_collect_start', 'host_ssh_collect_result') THEN
    RAISE EXCEPTION 'executor_audit: action not allowed';
  END IF;
  IF p_detail IS NULL OR jsonb_typeof(p_detail) <> 'object' OR octet_length(p_detail::text) > 2000 THEN
    RAISE EXCEPTION 'executor_audit: invalid detail';
  END IF;
  SELECT * INTO j FROM public.collection_jobs WHERE id = p_job_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'executor_audit: unknown job';
  END IF;
  INSERT INTO public.audit_log (actor_user_id, actor_username, action, target_type, target_id, detail)
  VALUES (NULL, 'executor', p_action, 'host', j.host_id::text,
          p_detail || jsonb_build_object('job_id', j.id, 'hostname', j.hostname, 'ip', j.ip));
END
$fn$
"""

# A2: `docker save` arsivi elle alinir (job yok); eylem adlari sabit, hedef yalniz IP metni.
_SAVE_AUDIT_FN = """
CREATE OR REPLACE FUNCTION executor_save_audit(p_action text, p_ip text, p_detail jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $fn$
BEGIN
  IF p_action NOT IN ('host_image_save_start', 'host_image_save_result') THEN
    RAISE EXCEPTION 'executor_save_audit: action not allowed';
  END IF;
  IF p_detail IS NULL OR jsonb_typeof(p_detail) <> 'object' OR octet_length(p_detail::text) > 2000
     OR p_ip IS NULL OR octet_length(p_ip) > 64 THEN
    RAISE EXCEPTION 'executor_save_audit: invalid input';
  END IF;
  INSERT INTO public.audit_log (actor_user_id, actor_username, action, target_type, target_id, detail)
  VALUES (NULL, 'executor', p_action, 'host_ip', p_ip, p_detail);
END
$fn$
"""

_HEARTBEAT_FN = """
CREATE OR REPLACE FUNCTION executor_heartbeat(p_detail jsonb) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $fn$
  INSERT INTO public.system_heartbeats (component, last_success_at, detail)
  VALUES ('executor', now(), CASE WHEN octet_length(p_detail::text) <= 2000 THEN p_detail ELSE '{}'::jsonb END)
  ON CONFLICT (component) DO UPDATE SET last_success_at = now(), detail = EXCLUDED.detail, updated_at = now()
$fn$
"""

_FUNCTIONS = (
    "executor_kill_switch()", "executor_audit(bigint, text, jsonb)", "executor_heartbeat(jsonb)",
    "executor_save_audit(text, text, jsonb)",
)


def apply_statements() -> List[str]:
    stmts = [CREATE_ROLE, _KILL_SWITCH_FN, _AUDIT_FN, _HEARTBEAT_FN, _SAVE_AUDIT_FN]
    stmts += [
        f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {ROLE}",
        f"GRANT USAGE ON SCHEMA public TO {ROLE}",
        f"GRANT SELECT ON collection_jobs TO {ROLE}",
        f"GRANT UPDATE (status, claimed_at, finished_at, error) ON collection_jobs TO {ROLE}",
        f"GRANT INSERT ON raw_collections TO {ROLE}",
        f"GRANT USAGE ON SEQUENCE raw_collections_id_seq TO {ROLE}",
    ]
    for fn in _FUNCTIONS:
        stmts.append(f"REVOKE ALL ON FUNCTION {fn} FROM PUBLIC")
        stmts.append(f"GRANT EXECUTE ON FUNCTION {fn} TO {ROLE}")
    return stmts


def revert_statements() -> List[str]:
    stmts = [f"DROP FUNCTION IF EXISTS {fn}" for fn in _FUNCTIONS]
    stmts.append(
        f"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE}') THEN
    REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {ROLE};
    REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {ROLE};
    REVOKE USAGE ON SCHEMA public FROM {ROLE};
    BEGIN
      DROP ROLE {ROLE};
    EXCEPTION WHEN dependent_objects_still_exist THEN
      RAISE NOTICE 'role {ROLE} kept: still referenced by another database';
    END;
  END IF;
END
$$
"""
    )
    return stmts
