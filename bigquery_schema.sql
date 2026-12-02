-- ============================================================================
-- BigQuery schema v2.1: GCP Security Validation (audit evidence)
-- Replace PROJECT with the hosting GCP project. Source: CSVs written by to_csv.py
--   findings.csv, projects.csv, runs.csv, run_errors.csv
-- Design goals: append-only history, proof of scan completeness, traceable
-- findings over time, integrity hashes, least-privilege friendly.
-- NOTE: CSV columns are mapped BY POSITION, so column order here must match to_csv.py.
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS `PROJECT.security_inventory`
OPTIONS (
  location = 'asia-southeast2',                 -- Jakarta. Confirm data-residency requirement with compliance.
  description = 'Automated GCP security validation: audit evidence',
  max_time_travel_hours = 168,                  -- 7 days recovery window for accidental changes
  labels = [('data_classification', 'confidential'), ('purpose', 'security_audit_evidence')]
  -- , default_kms_key_name = 'projects/KMS_PROJECT/locations/asia-southeast2/keyRings/RING/cryptoKeys/KEY'  -- CMEK, if required
);

-- 1) runs: one row per scan = the evidence header ------------------------------
CREATE TABLE IF NOT EXISTS `PROJECT.security_inventory.runs` (
  run_id                  STRING    NOT NULL OPTIONS (description = 'Unique scan id'),
  run_ts                  TIMESTAMP NOT NULL OPTIONS (description = 'Scan start time (source is WIB, stored as UTC instant)'),
  run_date                DATE      NOT NULL OPTIONS (description = 'Scan date (WIB)'),
  source_system           STRING    NOT NULL OPTIONS (description = 'Producing system, always gcp-inventory'),
  scope                   STRING    OPTIONS (description = 'organizations/ID, folders/ID or projects/ID that was scanned'),
  tool_version            STRING    OPTIONS (description = 'Version of inventory.py'),
  schema_version          INT64     OPTIONS (description = 'inventory.json schema version'),
  completeness_status     STRING    NOT NULL OPTIONS (description = 'COMPLETE | COMPLETE_WITH_ERRORS | PARTIAL. PARTIAL = project/folder listing failed, results may be incomplete'),
  projects_scanned        INT64,
  error_count             INT64     OPTIONS (description = 'Collection steps that failed; details in run_errors'),
  findings_total          INT64,
  findings_high           INT64,
  findings_medium         INT64,
  findings_low            INT64,
  service_accounts        INT64,
  user_managed_keys       INT64,
  api_keys                INT64,
  iam_bindings_scanned    INT64     OPTIONS (description = 'Project-level IAM bindings evaluated (including unflagged ones)'),
  inherited_iam_included  BOOL      OPTIONS (description = 'Whether org/folder inherited IAM was reported in this run'),
  extra_checks            STRING    OPTIONS (description = 'Optional check modules that were enabled'),
  source_sha256           STRING    OPTIONS (description = 'SHA-256 of inventory.json (raw data)'),
  findings_csv_sha256     STRING    OPTIONS (description = 'SHA-256 of findings.csv as loaded'),
  projects_csv_sha256     STRING    OPTIONS (description = 'SHA-256 of projects.csv as loaded')
)
PARTITION BY run_date
CLUSTER BY completeness_status
OPTIONS (description = 'One row per scan. Proves when, what scope, which tool version, and whether it was complete.');

-- 2) run_errors: what could NOT be read in a scan -------------------------------
CREATE TABLE IF NOT EXISTS `PROJECT.security_inventory.run_errors` (
  run_id         STRING    NOT NULL,
  run_ts         TIMESTAMP NOT NULL,
  run_date       DATE      NOT NULL,
  source_system  STRING    NOT NULL,
  project_id     STRING    OPTIONS (description = '"-" for scope-level steps'),
  step           STRING    OPTIONS (description = 'Collection step, e.g. scope:list_folders, ai_traffic'),
  error          STRING
)
PARTITION BY run_date
CLUSTER BY run_id, project_id
OPTIONS (description = 'Failed collection steps per scan (missing permissions, timeouts). Absence of data must not be read as absence of risk.');

-- 3) findings: one row per finding per scan ---------------------------------------
CREATE TABLE IF NOT EXISTS `PROJECT.security_inventory.findings` (
  run_id         STRING    NOT NULL,
  run_ts         TIMESTAMP NOT NULL,
  run_date       DATE      NOT NULL,
  source_system  STRING    NOT NULL,
  finding_id     STRING    NOT NULL OPTIONS (description = 'Stable hash of project|category|object|finding|role-or-key. Same issue = same id across runs'),
  severity       STRING    NOT NULL OPTIONS (description = 'High | Medium | Low'),
  category       STRING    NOT NULL OPTIONS (description = 'Identity & Access (IAM), Service Account Key, API Key, Organization Policy, AI Traffic, Inherited Access (IAM)'),
  level          STRING    OPTIONS (description = 'Project | Folder | Organization'),
  org_name       STRING,
  folder_path    STRING,
  project_id     STRING,
  project_name   STRING,
  object         STRING    OPTIONS (description = 'Affected object. IAM rows contain member emails: personal data, restrict with policy tags'),
  finding        STRING,
  detail         STRING,
  flags          STRING    OPTIONS (description = 'Raw rule flags separated by ;')
)
PARTITION BY run_date
CLUSTER BY severity, project_id, category
OPTIONS (description = 'One row per security finding per scan');

-- 4) projects: one row per project per scan --------------------------------------
CREATE TABLE IF NOT EXISTS `PROJECT.security_inventory.projects` (
  run_id             STRING    NOT NULL,
  run_ts             TIMESTAMP NOT NULL,
  run_date           DATE      NOT NULL,
  source_system      STRING    NOT NULL,
  org_name           STRING,
  folder_path        STRING,
  project_id         STRING,
  project_name       STRING,
  state              STRING    OPTIONS (description = 'Project lifecycle state'),
  billing_enabled    BOOL,
  billing_account    STRING,
  cloudrun_count     INT64,
  service_accounts   INT64,
  user_managed_keys  INT64,
  api_keys           INT64,
  iam_bindings       INT64,
  findings_high      INT64,
  findings_medium    INT64,
  findings_low       INT64
)
PARTITION BY run_date
CLUSTER BY project_id
OPTIONS (description = 'Project context and counts per scan. Projects with zero findings are listed too (proof they were scanned).');

-- 5) finding_status: remediation tracking, maintained by people (NOT loaded by the script)
CREATE TABLE IF NOT EXISTS `PROJECT.security_inventory.finding_status` (
  finding_id             STRING    NOT NULL,
  status                 STRING    NOT NULL OPTIONS (description = 'OPEN | IN_PROGRESS | REMEDIATED | RISK_ACCEPTED | FALSE_POSITIVE'),
  owner                  STRING,
  due_date               DATE,
  exception_approved_by  STRING,
  exception_expiry       DATE,
  notes                  STRING,
  updated_at             TIMESTAMP NOT NULL,
  updated_by             STRING    NOT NULL
)
CLUSTER BY finding_id
OPTIONS (description = 'Append-only status log. The latest row per finding_id is the current status.');

-- ============================================================================
-- VIEWS
-- ============================================================================
CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_latest_run` AS
SELECT * FROM `PROJECT.security_inventory.runs`
WHERE run_date >= DATE_SUB(CURRENT_DATE(), INTERVAL 400 DAY)
QUALIFY ROW_NUMBER() OVER (ORDER BY run_ts DESC) = 1;

CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_latest_findings` AS
SELECT f.*, r.completeness_status
FROM `PROJECT.security_inventory.findings` f
JOIN `PROJECT.security_inventory.v_latest_run` r USING (run_id)
WHERE f.run_date = r.run_date;

CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_latest_projects` AS
SELECT p.*
FROM `PROJECT.security_inventory.projects` p
JOIN `PROJECT.security_inventory.v_latest_run` r USING (run_id)
WHERE p.run_date = r.run_date;

-- Trend per scan (only trustworthy for scans with completeness_status = 'COMPLETE')
CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_trend` AS
SELECT run_id, run_ts, completeness_status, projects_scanned, findings_high, findings_medium, findings_low, findings_total
FROM `PROJECT.security_inventory.runs`;

-- Lifecycle of every finding across scans
CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_finding_lifecycle` AS
SELECT
  finding_id,
  ANY_VALUE(severity) AS severity, ANY_VALUE(category) AS category,
  ANY_VALUE(project_id) AS project_id, ANY_VALUE(object) AS object, ANY_VALUE(finding) AS finding,
  MIN(run_ts) AS first_seen, MAX(run_ts) AS last_seen, COUNT(DISTINCT run_id) AS scans_seen
FROM `PROJECT.security_inventory.findings`
GROUP BY finding_id;

-- Current status per finding (latest status row wins)
CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_current_status` AS
SELECT * FROM `PROJECT.security_inventory.finding_status`
WHERE TRUE
QUALIFY ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY updated_at DESC) = 1;

-- Open findings in the latest scan, with remediation status (what a manager reads)
CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_open_findings` AS
SELECT f.severity, f.category, f.project_id, f.project_name, f.object, f.finding, f.detail,
       l.first_seen, l.scans_seen,
       COALESCE(s.status, 'OPEN') AS status, s.owner, s.due_date, s.exception_expiry
FROM `PROJECT.security_inventory.v_latest_findings` f
JOIN `PROJECT.security_inventory.v_finding_lifecycle` l USING (finding_id)
LEFT JOIN `PROJECT.security_inventory.v_current_status` s USING (finding_id)
WHERE COALESCE(s.status, 'OPEN') NOT IN ('REMEDIATED', 'FALSE_POSITIVE');

-- ============================================================================
-- LOAD: APPEND-ONLY. Never use --replace: evidence must not be overwritten.
-- Run from the folder with the CSVs. Load findings/projects/run_errors first and runs LAST,
-- so a run only appears in `runs` when everything else is loaded.
--
--   bq load --source_format=CSV --skip_leading_rows=1 PROJECT:security_inventory.findings findings.csv
--   bq load --source_format=CSV --skip_leading_rows=1 PROJECT:security_inventory.projects projects.csv
--   bq load --source_format=CSV --skip_leading_rows=1 PROJECT:security_inventory.run_errors run_errors.csv
--   bq load --source_format=CSV --skip_leading_rows=1 PROJECT:security_inventory.runs runs.csv
--
-- BEFORE loading: make sure this run_id is not already in `runs` (loading the same CSVs twice duplicates rows):
--   SELECT COUNT(*) FROM `PROJECT.security_inventory.runs` WHERE run_id = '<run_id from runs.csv>';
--
-- AFTER loading: integrity check, loaded must equal findings_total:
--   SELECT r.run_id, r.findings_total, COUNT(f.finding_id) AS loaded
--   FROM `PROJECT.security_inventory.runs` r
--   LEFT JOIN `PROJECT.security_inventory.findings` f USING (run_id)
--   GROUP BY r.run_id, r.findings_total ORDER BY r.run_id DESC LIMIT 5;
-- ============================================================================