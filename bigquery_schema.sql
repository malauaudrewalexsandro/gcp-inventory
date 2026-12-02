-- ============================================================================
-- BigQuery schema: GCP Security Inventory (audit evidence)
-- Replace PROJECT with the GCP project that will host the dataset.
-- Source files: findings.csv and projects.csv produced by to_csv.py
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS `PROJECT.security_inventory`
OPTIONS (location = 'asia-southeast2', description = 'Automated GCP security validation results');

-- 1) findings: one row per finding (the audit evidence) ------------------------
CREATE TABLE IF NOT EXISTS `PROJECT.security_inventory.findings` (
  run_id        STRING  NOT NULL OPTIONS (description = 'Unique id of the scan run'),
  run_date      DATE    NOT NULL OPTIONS (description = 'Date of the scan (WIB)'),
  severity      STRING  NOT NULL OPTIONS (description = 'High | Medium | Low'),
  category      STRING  NOT NULL OPTIONS (description = 'Identity & Access (IAM), Service Account Key, API Key, Organization Policy, AI Traffic'),
  org_name      STRING  OPTIONS (description = 'Organization name'),
  folder_path   STRING  OPTIONS (description = 'Folder path of the project'),
  project_id    STRING  OPTIONS (description = 'GCP project id'),
  project_name  STRING  OPTIONS (description = 'GCP project display name'),
  object        STRING  OPTIONS (description = 'Affected object (member, service account, key, ...)'),
  finding       STRING  OPTIONS (description = 'Human-readable finding'),
  detail        STRING  OPTIONS (description = 'Role, risky permissions, key age, etc.'),
  flags         STRING  OPTIONS (description = 'Raw flags separated by ;')
)
PARTITION BY run_date
CLUSTER BY severity, project_id, category
OPTIONS (description = 'One row per security finding per scan run');

-- 2) projects: one row per project per run (context + counts) -------------------
CREATE TABLE IF NOT EXISTS `PROJECT.security_inventory.projects` (
  run_id             STRING  NOT NULL,
  run_date           DATE    NOT NULL,
  org_name           STRING,
  folder_path        STRING,
  project_id         STRING,
  project_name       STRING,
  billing_enabled    BOOL,
  cloudrun_count     INT64,
  service_accounts   INT64,
  user_managed_keys  INT64,
  api_keys           INT64,
  findings_high      INT64,
  findings_medium    INT64,
  findings_low       INT64
)
PARTITION BY run_date
CLUSTER BY project_id
OPTIONS (description = 'One row per project per scan run');

-- 3) Convenience views ------------------------------------------------------------
CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_latest_findings` AS
SELECT * FROM `PROJECT.security_inventory.findings`
WHERE run_date = (SELECT MAX(run_date) FROM `PROJECT.security_inventory.findings`);

CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_latest_projects` AS
SELECT * FROM `PROJECT.security_inventory.projects`
WHERE run_date = (SELECT MAX(run_date) FROM `PROJECT.security_inventory.projects`);

-- Trend per day (evidence that findings go down over time)
CREATE OR REPLACE VIEW `PROJECT.security_inventory.v_trend` AS
SELECT run_date, severity, COUNT(*) AS findings
FROM `PROJECT.security_inventory.findings`
GROUP BY run_date, severity;

-- ============================================================================
-- LOAD (run from the folder containing the CSVs). The $YYYYMMDD partition
-- decorator + --replace makes re-running the same day idempotent (no duplicates).
--
--   bq load --source_format=CSV --skip_leading_rows=1 --replace ^
--     "PROJECT:security_inventory.findings$20261201" findings.csv
--   bq load --source_format=CSV --skip_leading_rows=1 --replace ^
--     "PROJECT:security_inventory.projects$20261201" projects.csv
--
-- (PowerShell: use a backtick ` instead of ^ and escape the $ as `$)
-- ============================================================================
