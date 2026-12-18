-- hcsec-hunt query pack: Google Cloud audit logs exported to BigQuery through a log sink
--
-- Assumptions to check before running:
--   * Dataset `example-project.audit_logs` holds the sink tables cloudaudit_googleapis_com_activity and
--     cloudaudit_googleapis_com_data_access, partitioned on timestamp. Rename the dataset.
--   * Column paths follow the classic sink schema (protopayload_auditlog.*). Linked Log Analytics
--     datasets use a different schema (proto_payload.audit_log.*) and need the paths rewritten.
-- Status: syntax checked with sqlglot (bigquery dialect); not yet run against a live dataset.

-- @rule GCP-IAM-001 Service account keys created or uploaded
SELECT timestamp, resource.labels.project_id AS project,
       protopayload_auditlog.authenticationInfo.principalEmail AS principal,
       protopayload_auditlog.methodName AS method, protopayload_auditlog.resourceName AS resource_name,
       protopayload_auditlog.requestMetadata.callerIp AS caller_ip, insertId
FROM `example-project.audit_logs.cloudaudit_googleapis_com_activity`
WHERE timestamp >= TIMESTAMP('2026-11-01')
  AND protopayload_auditlog.methodName IN ('google.iam.admin.v1.CreateServiceAccountKey',
                                           'google.iam.admin.v1.UploadServiceAccountKey')
ORDER BY timestamp;

-- @rule GCP-IAM-002 SetIamPolicy calls whose request names a privileged role (diff against the previous policy)
SELECT timestamp, resource.labels.project_id AS project,
       protopayload_auditlog.authenticationInfo.principalEmail AS principal,
       protopayload_auditlog.serviceName AS service, protopayload_auditlog.resourceName AS resource_name,
       protopayload_auditlog.requestJson AS request_json, insertId
FROM `example-project.audit_logs.cloudaudit_googleapis_com_activity`
WHERE timestamp >= TIMESTAMP('2026-11-01')
  AND ENDS_WITH(protopayload_auditlog.methodName, 'SetIamPolicy')
  AND REGEXP_CONTAINS(protopayload_auditlog.requestJson,
        r'roles/(owner|editor|iam\.serviceAccountTokenCreator|iam\.serviceAccountUser|iam\.serviceAccountKeyAdmin|resourcemanager\.projectIamAdmin|iam\.securityAdmin|iam\.workloadIdentityPoolAdmin)')
ORDER BY timestamp;

-- @rule GCP-IMP-001 Service account tokens minted, with the federated subject when present
SELECT timestamp, resource.labels.project_id AS project,
       COALESCE(protopayload_auditlog.authenticationInfo.principalEmail,
                protopayload_auditlog.authenticationInfo.principalSubject) AS caller,
       protopayload_auditlog.methodName AS method,
       REGEXP_EXTRACT(protopayload_auditlog.resourceName, r'serviceAccounts/(.+)$') AS service_account,
       REGEXP_EXTRACT(protopayload_auditlog.authenticationInfo.principalSubject, r'/subject/(.+)$') AS token_subject,
       protopayload_auditlog.requestMetadata.callerIp AS caller_ip, insertId
FROM `example-project.audit_logs.cloudaudit_googleapis_com_data_access`
WHERE timestamp >= TIMESTAMP('2026-11-01')
  AND protopayload_auditlog.serviceName = 'iamcredentials.googleapis.com'
  AND protopayload_auditlog.methodName IN ('GenerateAccessToken', 'GenerateIdToken', 'SignJwt', 'SignBlob')
ORDER BY timestamp;

-- @rule GCP-SEC-001 Secret versions accessed per principal and secret
SELECT protopayload_auditlog.authenticationInfo.principalEmail AS principal,
       REGEXP_EXTRACT(protopayload_auditlog.resourceName, r'secrets/([^/]+)') AS secret,
       COUNT(*) AS reads, MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen
FROM `example-project.audit_logs.cloudaudit_googleapis_com_data_access`
WHERE timestamp >= TIMESTAMP('2026-11-01')
  AND protopayload_auditlog.methodName = 'google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion'
GROUP BY principal, secret
ORDER BY first_seen;

-- @rule GCP-IDN-001 Caller IPs and user agents per service account
SELECT protopayload_auditlog.authenticationInfo.principalEmail AS principal,
       protopayload_auditlog.requestMetadata.callerIp AS caller_ip,
       protopayload_auditlog.requestMetadata.callerSuppliedUserAgent AS user_agent,
       COUNT(*) AS calls, MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen
FROM `example-project.audit_logs.cloudaudit_googleapis_com_activity`
WHERE timestamp >= TIMESTAMP('2026-11-01')
  AND ENDS_WITH(protopayload_auditlog.authenticationInfo.principalEmail, 'gserviceaccount.com')
GROUP BY principal, caller_ip, user_agent
ORDER BY principal, first_seen;
