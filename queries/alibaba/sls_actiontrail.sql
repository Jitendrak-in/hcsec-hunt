-- hcsec-hunt query pack: Alibaba Cloud ActionTrail events delivered to Simple Log Service (SLS)
--
-- Run in the SLS console or `aliyun sls GetLogs` against the trail's Logstore. Statements use the SLS
-- form `search | SQL`; field names with dots are quoted. Field names assume the trail's default
-- index (event.eventName, event.userIdentity.userName ...); check them against your Logstore index.
-- Mainland-China regions: run these in the China site and keep results in region.
-- Status: written against ActionTrail documentation. The SQL half of each statement is parsed in the
-- test suite (sqlglot, Presto dialect); the search half before the pipe is not syntax-checked.

-- @rule ALI-RAM-001 AccessKeys created or re-enabled
(event.serviceName: Ram or event.serviceName: Ims) and (event.eventName: CreateAccessKey or event.eventName: UpdateAccessKey) | select __time__, "event.eventTime", "event.eventName", "event.userIdentity.userName", "event.userIdentity.accessKeyId", "event.sourceIpAddress", "event.acsRegion", "event.requestParameters.UserName", "event.requestParameters.Status", "event.eventId" order by __time__ limit 1000

-- @rule ALI-RAM-002 Policies attached or policy versions changed
(event.serviceName: Ram or event.serviceName: Ims) and (event.eventName: AttachPolicyToUser or event.eventName: AttachPolicyToRole or event.eventName: AttachPolicyToGroup or event.eventName: CreatePolicyVersion or event.eventName: SetDefaultPolicyVersion or event.eventName: CreatePolicy) | select __time__, "event.eventName", "event.userIdentity.userName", "event.requestParameters.PolicyName", "event.requestParameters.PolicyType", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-RAM-003 Role trust changes and new identities
(event.serviceName: Ram or event.serviceName: Ims) and (event.eventName: UpdateRole or event.eventName: CreateRole or event.eventName: CreateUser or event.eventName: CreateLoginProfile or event.eventName: UpdateLoginProfile) | select __time__, "event.eventName", "event.userIdentity.userName", "event.requestParameters.RoleName", "event.requestParameters.UserName", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-RAM-004 OIDC and SAML provider changes
(event.serviceName: Ram or event.serviceName: Ims) and (event.eventName: CreateOIDCProvider or event.eventName: UpdateOIDCProvider or event.eventName: CreateSAMLProvider or event.eventName: UpdateSAMLProvider or event.eventName: AddClientIdToOIDCProvider or event.eventName: AddFingerprintToOIDCProvider) | select __time__, "event.eventName", "event.userIdentity.userName", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-STS-001 Role assumptions (compare with run windows)
event.serviceName: Sts and (event.eventName: AssumeRole or event.eventName: AssumeRoleWithOIDC or event.eventName: AssumeRoleWithSAML) | select __time__, "event.eventName", "event.userIdentity.userName", "event.requestParameters.RoleArn", "event.requestParameters.RoleSessionName", "event.sourceIpAddress", "event.errorCode", "event.eventId" order by __time__ limit 1000

-- @rule ALI-AK-001 Source IPs per AccessKey (compare with allowed networks)
* | select "event.userIdentity.accessKeyId" as access_key, "event.userIdentity.userName" as user_name, "event.sourceIpAddress" as source_ip, count(*) as events, min(__time__) as first_seen, max(__time__) as last_seen group by access_key, user_name, source_ip order by first_seen limit 5000

-- @rule ALI-LOG-001 Trails stopped, deleted or changed and log stores removed
(event.serviceName: Actiontrail and (event.eventName: DeleteTrail or event.eventName: StopLogging or event.eventName: UpdateTrail)) or event.eventName: DeleteLogStore or event.eventName: DeleteProject | select __time__, "event.serviceName", "event.eventName", "event.userIdentity.userName", "event.requestParameters.Name", "event.requestParameters.project", "event.requestParameters.logstore", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-ECS-001 Security group rules opened to 0.0.0.0/0
-- Current requests carry Permissions.N.SourceCidrIp; older ones the top-level SourceCidrIp. The text search covers both.
event.serviceName: Ecs and (event.eventName: AuthorizeSecurityGroup or event.eventName: ModifySecurityGroupRule) and "0.0.0.0/0" | select __time__, "event.eventName", "event.userIdentity.userName", "event.requestParameters.SecurityGroupId", "event.requestParameters.PortRange", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-ECS-002 Cloud Assistant commands and key pairs
event.serviceName: Ecs and (event.eventName: InvokeCommand or event.eventName: RunCommand or event.eventName: CreateCommand or event.eventName: ImportKeyPair or event.eventName: AttachKeyPair) | select __time__, "event.eventName", "event.userIdentity.userName", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-OSS-001 OSS bucket ACL and policy changes
event.serviceName: Oss and (event.eventName: PutBucketAcl or event.eventName: PutBucketPolicy or event.eventName: DeleteBucketPolicy) | select __time__, "event.eventName", "event.userIdentity.userName", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-KMS-001 Secret reads
event.serviceName: Kms and event.eventName: GetSecretValue | select __time__, "event.userIdentity.userName", "event.requestParameters.SecretName", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-KMS-002 Keys disabled or scheduled for deletion
event.serviceName: Kms and (event.eventName: DisableKey or event.eventName: ScheduleKeyDeletion) | select __time__, "event.eventName", "event.userIdentity.userName", "event.requestParameters.KeyId", "event.sourceIpAddress", "event.eventId" order by __time__ limit 1000

-- @rule ALI-REC-001 Hours with ten or more permission errors per identity
event.errorCode: NoPermission or event.errorCode: Forbidden* | select "event.userIdentity.userName" as user_name, date_trunc('hour', __time__) as hour, count(*) as errors group by user_name, hour having count(*) >= 10 order by hour limit 1000
