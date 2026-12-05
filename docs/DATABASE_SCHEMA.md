# Database Schema

Source: live introspection of the dev database (PostgreSQL 16, `offensivex` on `localhost:5433`) on 2026-10-17 and `backend/src/offensivex/db/models.py`. Alembic head: `0006_scope_rule_ports` (chain `0001_baseline → 0002_domain_model → 0003_report_content → 0004_auth_and_audit → 0005_target_entry_point → 0006_scope_rule_ports`). Other databases on the server: `offensivex_test` (pytest), `offensivex_audit` (unrelated to this audit's runs).

**Dated 2026-10-17.** Not reflected below: migrations `0007_cloud_scope`, `0008_cve_snapshot` (`cve_snapshots`, `cve_records`, `cve_product_ranges`) and `0009_exploit_data` (`exploit_snapshots`, `kev_entries`, `epss_scores`). The head is now `0009`.

## Tables (17 + `alembic_version`)

| Table | Columns |
|---|---|
| `targets` | id, name, type, entry_point, default_exposure, default_criticality, created_at, updated_at |
| `authorizations` | id, target_id→targets, version, attestation, valid_from, valid_until, status (pending/approved/rejected/revoked/expired), submitted_by_id→users, decided_by_id→users, created_at, updated_at |
| `scope_rules` | id, authorization_id→authorizations, rule_type, pattern, is_exclusion, ports, created_at |
| `assessments` | id, target_id→targets, authorization_id→authorizations, scan_mode, validation_enabled, status, started_at, finished_at, created_at, updated_at |
| `agent_runs` | id, assessment_id, agent_type, status, attempts, input_ref, output_ref (failure reason), started_at, finished_at, created_at |
| `tool_executions` | id, agent_run_id, tool_name, capability, scope_decision, status, argv, artifact_hash, exit_status, started_at, finished_at, created_at |
| `assets` | id, assessment_id, asset_type, canonical_key, attributes, criticality, exposure, scope_state, created_at, updated_at |
| `observations` | id, type, source, asset_id, tool_execution_id, confidence, data, created_at |
| `findings` | id, assessment_id, asset_id, title, description, severity, confidence, cvss_score, cvss_vector, cve, cwe, source, source_reference, affected_component, status, risk_score, risk_breakdown, risk_model_version, first_seen, last_seen |
| `evidence` | id, finding_id, kind, tool_execution_id, excerpt, artifact_ref, captured_at |
| `attack_nodes` | id, assessment_id, asset_id, access_level, created_at |
| `attack_edges` | id, src_node_id, dst_node_id, relationship_type, cause_type, cause_id, rule_id, evidence_level, created_at |
| `attack_paths` | id, assessment_id, entry_node_id, target_node_id, edge_ids, path_risk, evidence_level, rules_version, created_at |
| `reports` | id, assessment_id, formats, included_scan_ids, provenance, generated_at, content_json, content_markdown |
| `users` | id, username, password_hash (argon2id), role (viewer/analyst/admin), is_active, last_login_at, created_at, updated_at |
| `auth_sessions` | id, user_id→users, token_hash, csrf_token, created_at, expires_at, revoked_at |
| `audit_log` | id, occurred_at, actor_user_id→users, actor_username, action, outcome, target_type, target_id, request_id, details |

## Relationships

```mermaid
erDiagram
  targets ||--o{ authorizations : has
  authorizations ||--o{ scope_rules : contains
  targets ||--o{ assessments : scanned_by
  authorizations ||--o{ assessments : authorizes
  assessments ||--o{ agent_runs : runs
  agent_runs ||--o{ tool_executions : calls
  assessments ||--o{ assets : discovers
  assets ||--o{ observations : has
  tool_executions ||--o{ observations : produces
  assessments ||--o{ findings : yields
  assets ||--o{ findings : affects
  findings ||--o{ evidence : backed_by
  tool_executions ||--o{ evidence : source_of
  assessments ||--o{ attack_nodes : graph
  attack_nodes ||--o{ attack_edges : src_dst
  assessments ||--o{ attack_paths : paths
  assessments ||--o{ reports : reported_in
  users ||--o{ auth_sessions : owns
  users ||--o{ audit_log : acts
```

State machines (`db/transitions.py`): Authorization, Assessment, Finding (`discovered → suspected → investigating → confirmed/rejected → reported`; nothing sets `reported` since ADR-035), AgentRun, ToolExecution.

## Observed data (dev DB, before/after this audit)

Before: users 24, targets 13, assessments 5, findings 3. This audit added 2 users (`audit-admin`, `audit-analyst`), target `audit-lab`, 1 assessment, 3 findings, 1 report, audit rows. The DB also contains leftovers from earlier test runs (`phase2-api-*.test` targets, ~20 generated `admin-*`/`analyst-*` users) — evidence that some test paths write to the dev DB. **Confirmed:** after the full pytest run in this audit the dev DB went from 26 to 33 users and 14 to 18 targets, because `backend/tests/integration/test_phase2_api.py:26` hardcodes the dev database URL instead of using `OFFENSIVEX_TEST_DATABASE_URL`.

## Inspect / back up / restore

```bash
docker exec offensivex-postgres-1 psql -U offensivex -d offensivex -c "\dt"
docker exec offensivex-postgres-1 pg_dump -U offensivex offensivex > offensivex_backup.sql
# restore into an empty database:
docker exec -i offensivex-postgres-1 psql -U offensivex -d offensivex < offensivex_backup.sql
```
(Standard PostgreSQL tooling; dump and restore were NOT executed in this audit.) Migrations: `cd backend && .venv/Scripts/alembic upgrade head`.
