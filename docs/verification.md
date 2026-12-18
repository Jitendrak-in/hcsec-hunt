# Event-name and field-path verification

## Method

On 14 Dec 2026 an independent reviewer checked every rule that names events or operations: 84 of the 126 rules. The reviewer had not seen how the rules were written. Each rule's event names, services and key field paths were compared against the vendors' official documentation.

- **Confirmed** means the reviewer saw the exact name on an official page.
- **Wrong** means the name exists in a different form, belongs to another service, or the field is absent.
- **Unconfirmed** means no page showed it either way.

| Platform | Confirmed | Wrong (now corrected) | Unconfirmed |
|---|---|---|---|
| AWS | 15 | 4 | 1 |
| Azure / Entra ID | 6 | 5 | 6 |
| Google Cloud | 7 | 2 | 5 |
| Alibaba Cloud | 4 | 6 | 1 |
| GitHub | 11 | 5 | 1 |
| HCP Terraform | 1 | 4 | 0 |
| **Total** | **44** | **26** | **14** |

Many of the "wrong" items were partial. The event name was right, but a field path or service code covered only some of the listed operations. Every wrong item has been corrected in `hcsec_hunt/rules/catalog.yaml`, the query packs and the normalizers. Regression tests cover the corrections (`test_corrected_operation_names`, plus the Azure and Alibaba normalizer tests).

## Corrections applied

| Rule | Correction |
|---|---|
| AWS-LOG-001 | The target field depends on the operation: `name` for StopLogging, DeleteTrail and UpdateTrail; `trailName` for PutEventSelectors; `eventDataStore` for event data stores. The Athena query extracts all three. |
| AWS-SEC-001 | BatchGetSecretValue uses `secretIdList` or `filters` and also logs one GetSecretValue per secret. GetParameters uses `names`; GetParametersByPath uses `path`. |
| AWS-NET-001 | ModifySecurityGroupRules carries `GroupId` and `SecurityGroupRule.N`, not `ipPermissions`. Detection searches the whole request, so both shapes are covered. The CloudTrail nesting still needs a live sample. |
| AWS-EC2-001 | SendCommand uses `instanceIds` or `targets`; StartSession uses `target`. |
| AZ-RBAC-001/002 | `requestbody` is a JSON string whose key casing varies (`Properties.RoleDefinitionId`). The normalizer now reads it case-insensitively, and the KQL coalesces both casings. |
| AZ-LOG-001, AZ-STG-001 | Operation names now follow Microsoft's casing. Matching was already case-insensitive. |
| AZ-ENTRA-002 | No Entra audit activity is named "federated identity credential". Changes are logged as `Update application`, so the dead branch was removed. Rule marked *needs_live*. |
| GCP-ORG-001 | Resource Manager v1 logs `setOrgPolicy` and `clearOrgPolicy` in lower camel case, so the pattern is now case-insensitive. |
| GCP-CMP-001 | Compute Engine strips metadata values from the audit log. The rule now detects the call only; read the current metadata to see what was added. |
| GCP-LOG-001 | Audit-configuration removals appear on the Resource Manager SetIamPolicy. The pattern is now case-insensitive. Rule marked *needs_live*. |
| ALI-RAM-001/003/004 | OIDC and SAML provider events, and some AccessKey and user events, are logged under the **Ims** service code, not Ram. Rules and SLS queries now accept both. |
| ALI-LOG-001 | SLS DeleteLogStore carries `project` and `logstore`. Service codes are Actiontrail and SLS. |
| ALI-ECS-001 | Current requests use `Permissions.N.SourceCidrIp`; the top-level `SourceCidrIp` is deprecated. Detection searches the whole request. |
| ALI-ECS-002 | InvokeCommand and RunCommand use `InstanceId.N`. |
| GH-BP-001 | `protected_branch.*` events carry the branch in `name`; `branch` appears only on policy_override. Rulesets use `ruleset_name` and `ruleset_conditions`. |
| GH-RUN-001 | `org.update_repo_self_hosted_runners_policy` is not documented and was removed. `runner_name` is not a field of these actions. Rule marked *needs_live*. |
| GH-APP-001, GH-TOK-001 | These events have no `permissions` field. `version_updated` carries `events_added` and `events_removed`. |
| GH-OAUTH-001 | The field is `oauth_application_name`. |
| TFC-VAR-001 | There is no `varset` audit event, so variable sets are compared through the API inventory instead. |
| TFC-TOK-001 | Only `authentication_token.create` is documented. Agent tokens have only a destroy event, so agent pools are reviewed through the inventory. |
| TFC-VCS-001 | Run tasks are `workspace_task.*`, not `run_task`. `oauth_client` supports create, update and destroy; `vcs_repo` supports create only. |
| TFC-REG-001 | `registry_module` supports update and destroy. Provider, version and platform events support create and destroy. |

## Still unconfirmed (rules marked *needs_live*)

The event names for these rules are confirmed. A request or response field they rely on still needs a live export:

- AWS-S3-001
- AZ-KV-002, AZ-STG-002, AZ-NET-001, AZ-MI-001, AZ-ENTRA-001, AZ-ENTRA-004
- GCP-IAM-004, GCP-STS-001, GCP-STATE-001, GCP-LOG-001, GCP-NET-001
- ALI-OSS-001
- GH-GIT-001

The full list of *needs_live* rules (26) is in the matrix sheet's "Validation basis" column and in `catalog.yaml`.

## Sources used by the review

- AWS: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventSelectors.html, https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteEventDataStore.html, https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html, https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameters.html, https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySecurityGroupRules.html
- Azure / Entra ID: https://learn.microsoft.com/azure/role-based-access-control/permissions/monitor, https://learn.microsoft.com/azure/role-based-access-control/permissions/storage, https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
- Google Cloud: https://docs.cloud.google.com/resource-manager/docs/audit-logging, https://docs.cloud.google.com/compute/docs/logging/audit-logging
- Alibaba Cloud: https://www.alibabacloud.com/help/en/actiontrail/product-overview/audit-events-of-ims, https://www.alibabacloud.com/help/en/sls/developer-reference/api-sls-2020-12-30-deletelogstore, https://www.alibabacloud.com/help/en/ecs/developer-reference/api-ecs-2014-05-26-authorizesecuritygroup
- GitHub: https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise
- HCP Terraform: https://developer.hashicorp.com/terraform/cloud-docs/api-docs/audit-trails
