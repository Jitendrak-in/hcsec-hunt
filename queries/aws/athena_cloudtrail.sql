-- hcsec-hunt query pack: AWS CloudTrail in Amazon Athena (engine v3, Trino SQL)
--
-- Assumptions to check before running:
--   * cloudtrail_logs is the table created from the AWS documentation "Querying AWS CloudTrail logs",
--     with partition projection on the string partition "timestamp" (yyyy/MM/dd). Rename to your table.
--   * Organization trails add account and region partitions; add them to the WHERE clauses to prune scans.
--   * requestparameters and responseelements are JSON strings, read with json_extract_scalar.
--   * hcsec_automation_identities is the inventory exported by `hcsec-hunt export-identities`:
--       CREATE EXTERNAL TABLE hcsec_automation_identities (
--         identity_key string, platform string, pattern string, credential string, privilege_tier int)
--       ROW FORMAT DELIMITED FIELDS TERMINATED BY ','
--       LOCATION 's3://EXAMPLE-BUCKET/hcsec/identities/'
--       TBLPROPERTIES ('skip.header.line.count'='1');
--     Patterns use * as wildcard and are matched with LIKE after replacing * with %.
--   * Dates: edit the partition range and the timestamps (window 1 Nov 2026 to the run date).
-- Status: syntax checked with sqlglot (trino dialect). Column names follow the AWS DDL and still need a
-- live run; S3 data-event queries return rows only where data events are enabled.

-- @rule AWS-STS-001 Web-identity federation into an automation role (feed results to hcsec-hunt analyze)
SELECT eventtime, recipientaccountid, awsregion,
       json_extract_scalar(requestparameters, '$.roleArn') AS role_arn,
       json_extract_scalar(responseelements, '$.subjectFromWebIdentityToken') AS token_subject,
       json_extract_scalar(responseelements, '$.provider') AS oidc_provider,
       useridentity.principalid AS federated_principal,
       json_extract_scalar(responseelements, '$.credentials.accessKeyId') AS issued_key,
       sourceipaddress, useragent, errorcode, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'sts.amazonaws.com'
  AND eventname = 'AssumeRoleWithWebIdentity'
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE a.platform = 'aws'
                AND json_extract_scalar(requestparameters, '$.roleArn') LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-STS-002 Distinct token subjects per role, to compare with allowed_subjects (failures included)
SELECT json_extract_scalar(requestparameters, '$.roleArn') AS role_arn,
       COALESCE(json_extract_scalar(responseelements, '$.subjectFromWebIdentityToken'), useridentity.username) AS token_subject,
       COALESCE(errorcode, 'success') AS outcome,
       count(*) AS events, min(eventtime) AS first_seen, max(eventtime) AS last_seen
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'sts.amazonaws.com'
  AND eventname = 'AssumeRoleWithWebIdentity'
GROUP BY 1, 2, 3
ORDER BY role_arn, first_seen;

-- @rule AWS-STS-003 HCP Terraform federation after the suspension began (9 Dec 2026 16:13 UTC)
SELECT eventtime, recipientaccountid,
       json_extract_scalar(requestparameters, '$.roleArn') AS role_arn,
       COALESCE(json_extract_scalar(responseelements, '$.subjectFromWebIdentityToken'), useridentity.username) AS token_subject,
       useridentity.principalid AS federated_principal, sourceipaddress, errorcode, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/12/09' AND '2026/12/31'
  AND eventsource = 'sts.amazonaws.com'
  AND eventname = 'AssumeRoleWithWebIdentity'
  AND from_iso8601_timestamp(eventtime) >= from_iso8601_timestamp('2026-12-09T16:13:00Z')
  AND (useridentity.principalid LIKE 'app.terraform.io:%'
       OR json_extract_scalar(responseelements, '$.provider') LIKE '%app.terraform.io%')
ORDER BY eventtime;

-- @rule AWS-STS-004 AssumeRole into automation roles: who called, from where
SELECT eventtime, recipientaccountid, useridentity.arn AS caller_arn, useridentity.type AS caller_type,
       json_extract_scalar(requestparameters, '$.roleArn') AS role_arn,
       json_extract_scalar(requestparameters, '$.roleSessionName') AS session_name,
       sourceipaddress, useragent, errorcode, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'sts.amazonaws.com'
  AND eventname = 'AssumeRole'
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE a.platform = 'aws'
                AND json_extract_scalar(requestparameters, '$.roleArn') LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-IAM-001 Long-lived credentials created or re-enabled by automation identities
SELECT eventtime, recipientaccountid,
       COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       useridentity.accesskeyid AS session_key, eventname,
       json_extract_scalar(requestparameters, '$.userName') AS target_user,
       json_extract_scalar(responseelements, '$.accessKey.accessKeyId') AS new_access_key,
       sourceipaddress, useragent, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'iam.amazonaws.com'
  AND eventname IN ('CreateAccessKey', 'UpdateAccessKey', 'CreateLoginProfile', 'UpdateLoginProfile',
                    'CreateServiceSpecificCredential', 'UploadSSHPublicKey', 'UploadSigningCertificate')
  AND errorcode IS NULL
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-IAM-002 IAM users and roles created by automation identities
SELECT eventtime, recipientaccountid,
       COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn, eventname,
       COALESCE(json_extract_scalar(requestparameters, '$.roleName'), json_extract_scalar(requestparameters, '$.userName')) AS created,
       json_extract_scalar(requestparameters, '$.assumeRolePolicyDocument') AS trust_policy,
       sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'iam.amazonaws.com'
  AND eventname IN ('CreateUser', 'CreateRole')
  AND errorcode IS NULL
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-IAM-003 Trust policy and identity-provider changes by any principal
SELECT eventtime, recipientaccountid, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       useridentity.type AS principal_type, eventname, requestparameters, sourceipaddress, useragent, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'iam.amazonaws.com'
  AND eventname IN ('UpdateAssumeRolePolicy', 'CreateOpenIDConnectProvider', 'UpdateOpenIDConnectProviderThumbprint',
                    'AddClientIDToOpenIDConnectProvider', 'CreateSAMLProvider', 'UpdateSAMLProvider')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-IAM-004 Permission expansion by automation identities
SELECT eventtime, recipientaccountid, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventname, json_extract_scalar(requestparameters, '$.policyArn') AS policy_arn,
       COALESCE(json_extract_scalar(requestparameters, '$.roleName'), json_extract_scalar(requestparameters, '$.userName'),
                json_extract_scalar(requestparameters, '$.groupName')) AS target,
       sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'iam.amazonaws.com'
  AND eventname IN ('AttachRolePolicy', 'AttachUserPolicy', 'AttachGroupPolicy', 'PutRolePolicy', 'PutUserPolicy',
                    'PutGroupPolicy', 'CreatePolicyVersion', 'SetDefaultPolicyVersion', 'AddUserToGroup',
                    'DeleteRolePermissionsBoundary', 'DeleteUserPermissionsBoundary')
  AND errorcode IS NULL
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-IAM-005 AdministratorAccess or IAMFullAccess attached by any principal
SELECT eventtime, recipientaccountid, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventname, json_extract_scalar(requestparameters, '$.policyArn') AS policy_arn, requestparameters, sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'iam.amazonaws.com'
  AND eventname IN ('AttachRolePolicy', 'AttachUserPolicy', 'AttachGroupPolicy')
  AND regexp_like(json_extract_scalar(requestparameters, '$.policyArn'), '(AdministratorAccess|IAMFullAccess)$')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-LOG-001 CloudTrail stopped, deleted or narrowed
-- The target is requestParameters.name (StopLogging, DeleteTrail, UpdateTrail), trailName (PutEventSelectors)
-- or eventDataStore (DeleteEventDataStore, StopEventDataStoreIngestion).
SELECT eventtime, recipientaccountid, awsregion, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventname,
       COALESCE(json_extract_scalar(requestparameters, '$.name'), json_extract_scalar(requestparameters, '$.trailName'),
                json_extract_scalar(requestparameters, '$.eventDataStore')) AS trail_or_store,
       requestparameters, sourceipaddress, useragent, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'cloudtrail.amazonaws.com'
  AND eventname IN ('StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors', 'DeleteEventDataStore',
                    'StopEventDataStoreIngestion')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-LOG-002 GuardDuty, Security Hub, Config and Flow Logs disabled or suppressed
SELECT eventtime, recipientaccountid, awsregion, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventsource, eventname, requestparameters, sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource IN ('guardduty.amazonaws.com', 'securityhub.amazonaws.com', 'config.amazonaws.com', 'ec2.amazonaws.com')
  AND eventname IN ('DeleteDetector', 'UpdateDetector', 'DisassociateFromMasterAccount', 'DisassociateFromAdministratorAccount',
                    'DeleteMembers', 'StopMonitoringMembers', 'CreateFilter', 'UpdateFilter', 'CreateIPSet', 'UpdateIPSet',
                    'DisableSecurityHub', 'BatchDisableStandards', 'StopConfigurationRecorder',
                    'DeleteConfigurationRecorder', 'DeleteDeliveryChannel', 'DeleteFlowLogs')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-SEC-001 Secret reads by automation identities (compare times with run windows)
-- BatchGetSecretValue also writes one GetSecretValue entry per secret: count secrets, not calls.
SELECT eventtime, recipientaccountid, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       useridentity.accesskeyid AS session_key, eventsource, eventname,
       COALESCE(json_extract_scalar(requestparameters, '$.secretId'), json_extract_scalar(requestparameters, '$.name'),
                json_extract_scalar(requestparameters, '$.path'), json_format(json_extract(requestparameters, '$.names')),
                json_format(json_extract(requestparameters, '$.secretIdList'))) AS secret,
       sourceipaddress, useragent, errorcode, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource IN ('secretsmanager.amazonaws.com', 'ssm.amazonaws.com')
  AND eventname IN ('GetSecretValue', 'BatchGetSecretValue', 'GetParameter', 'GetParameters', 'GetParametersByPath')
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-STATE-001 Terraform state object access (S3 data events; edit bucket and prefix)
SELECT eventtime, recipientaccountid, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       useridentity.type AS principal_type, eventname,
       json_extract_scalar(requestparameters, '$.bucketName') AS bucket,
       json_extract_scalar(requestparameters, '$.key') AS object_key,
       sourceipaddress, useragent, errorcode, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 's3.amazonaws.com'
  AND eventname IN ('GetObject', 'PutObject', 'DeleteObject')
  AND json_extract_scalar(requestparameters, '$.bucketName') = 'example-tfstate-bucket'
ORDER BY eventtime;

-- @rule AWS-NET-001 Security group ingress opened to the internet
SELECT eventtime, recipientaccountid, awsregion, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventname, json_extract_scalar(requestparameters, '$.groupId') AS group_id, requestparameters, sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'ec2.amazonaws.com'
  AND eventname IN ('AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules')
  AND (requestparameters LIKE '%0.0.0.0/0%' OR requestparameters LIKE '%::/0%')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-S3-001 Bucket policy, ACL, public-access block, replication or logging changes
SELECT eventtime, recipientaccountid, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventname, json_extract_scalar(requestparameters, '$.bucketName') AS bucket, requestparameters, sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 's3.amazonaws.com'
  AND eventname IN ('PutBucketPolicy', 'DeleteBucketPolicy', 'PutBucketAcl', 'PutBucketPublicAccessBlock',
                    'DeleteBucketPublicAccessBlock', 'PutBucketReplication', 'PutBucketLogging')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-KMS-001 Key policy changes, disabled keys and scheduled deletions
SELECT eventtime, recipientaccountid, awsregion, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventname, json_extract_scalar(requestparameters, '$.keyId') AS key_id, sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'kms.amazonaws.com'
  AND eventname IN ('PutKeyPolicy', 'ScheduleKeyDeletion', 'DisableKey')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-EC2-001 Key pairs, password data, user data and remote commands by automation identities
SELECT eventtime, recipientaccountid, awsregion, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventsource, eventname, requestparameters, sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource IN ('ec2.amazonaws.com', 'ssm.amazonaws.com', 'ec2-instance-connect.amazonaws.com')
  AND eventname IN ('CreateKeyPair', 'ImportKeyPair', 'GetPasswordData', 'ModifyInstanceAttribute', 'SendCommand',
                    'StartSession', 'SendSSHPublicKey')
  AND errorcode IS NULL
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-EXF-001 Snapshots and images shared outside the account
SELECT eventtime, recipientaccountid, awsregion, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventsource, eventname, requestparameters, sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource IN ('ec2.amazonaws.com', 'rds.amazonaws.com')
  AND eventname IN ('ModifySnapshotAttribute', 'ModifyImageAttribute', 'ModifyDBSnapshotAttribute',
                    'ModifyDBClusterSnapshotAttribute')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-ORG-001 Service control policies and organization membership changes
SELECT eventtime, recipientaccountid, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventname, requestparameters, sourceipaddress, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'organizations.amazonaws.com'
  AND eventname IN ('LeaveOrganization', 'DetachPolicy', 'DisablePolicyType', 'DeletePolicy', 'UpdatePolicy')
  AND errorcode IS NULL
ORDER BY eventtime;

-- @rule AWS-REC-001 Hours with ten or more denied calls per automation identity
SELECT COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       date_trunc('hour', from_iso8601_timestamp(eventtime)) AS hour_utc,
       count(*) AS denied_calls,
       count(DISTINCT eventsource) AS services,
       array_join(slice(array_agg(DISTINCT eventname), 1, 20), ', ') AS sample_operations,
       array_join(array_agg(DISTINCT sourceipaddress), ', ') AS source_ips
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND regexp_like(errorcode, '(?i)(AccessDenied|UnauthorizedOperation|UnauthorizedAccess|Forbidden)')
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
GROUP BY 1, 2
HAVING count(*) >= 10
ORDER BY hour_utc;

-- @rule AWS-IDN-001 Console sign-in or console sessions for automation identities
SELECT eventtime, recipientaccountid, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventname, json_extract_scalar(additionaleventdata, '$.MFAUsed') AS mfa_used, sourceipaddress, useragent, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND (eventname = 'ConsoleLogin' OR useragent LIKE '%console.amazonaws.com%')
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-IDN-002 Source IPs per automation identity (compare with allowed_source_cidrs)
SELECT COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       sourceipaddress, count(*) AS events, min(eventtime) AS first_seen, max(eventtime) AS last_seen,
       count(DISTINCT eventname) AS operations
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
GROUP BY 1, 2
ORDER BY principal_arn, first_seen;

-- @rule AWS-IDN-003 Regions per automation identity
SELECT COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       awsregion, count(*) AS events, min(eventtime) AS first_seen, max(eventtime) AS last_seen
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
GROUP BY 1, 2
ORDER BY principal_arn, events DESC;

-- @rule AWS-IDN-004 User agents per automation identity
SELECT COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       useragent, count(*) AS events, min(eventtime) AS first_seen, max(eventtime) AS last_seen
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventname <> 'AssumeRoleWithWebIdentity'
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
GROUP BY 1, 2
ORDER BY principal_arn, events DESC;

-- @rule AWS-IDN-005 Long-term access keys used by identities inventoried as federated
SELECT eventtime, useridentity.arn AS principal_arn, useridentity.accesskeyid AS access_key, eventsource, eventname,
       sourceipaddress, useragent, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND useridentity.accesskeyid LIKE 'AKIA%'
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE a.credential = 'oidc_federation'
                AND COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule AWS-IDN-006 GetCallerIdentity by automation identities (compare with run windows)
SELECT eventtime, COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       useridentity.accesskeyid AS session_key, sourceipaddress, useragent, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND eventsource = 'sts.amazonaws.com'
  AND eventname = 'GetCallerIdentity'
  AND EXISTS (SELECT 1 FROM hcsec_automation_identities a
              WHERE COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) LIKE replace(a.pattern, '*', '%'))
ORDER BY eventtime;

-- @rule IOC-001 HCSEC-2026-64 indicators as source IPs (official list, plus the third-party user agent as context)
SELECT eventtime, recipientaccountid, awsregion, useridentity.type AS principal_type,
       COALESCE(useridentity.sessioncontext.sessionissuer.arn, useridentity.arn) AS principal_arn,
       eventsource, eventname, sourceipaddress, useragent, errorcode, eventid
FROM cloudtrail_logs
WHERE "timestamp" BETWEEN '2026/11/01' AND '2026/12/31'
  AND (sourceipaddress IN ('154.192.25.245', '32.197.127.15', '84.75.40.249', '82.47.0.124')
       OR useragent = 'curl/8.18.0')
ORDER BY eventtime;
