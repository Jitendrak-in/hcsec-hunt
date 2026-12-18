<#
.SYNOPSIS
  Read-only export of Azure Activity Log, Entra directory audits and workload sign-ins for hcsec-hunt.

.DESCRIPTION
  Uses Az.Monitor and Microsoft.Graph (beta for service-principal sign-ins). Every cmdlet here only
  reads. Output is JSON per source in -OutputPath, ready for `hcsec-hunt analyze --input`.
  Required: Reader on each subscription; AuditLog.Read.All and Directory.Read.All in Graph.
  Status: NOT TESTED. Neither parsed nor run in this build (no PowerShell runtime was available).
  Review it and run it against a test subscription before relying on it; the Python collector and
  queries/azure/cli.sh cover the same exports and were tested.

.EXAMPLE
  ./Export-HcsecAzureEvidence.ps1 -SubscriptionId 00000000-0000-0000-0000-000000000000 -Start 2026-11-01
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$SubscriptionId,
    [Parameter(Mandatory = $true)][datetime]$Start,
    [datetime]$End = (Get-Date).ToUniversalTime(),
    [string]$OutputPath = './azure-evidence'
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null
$startIso = $Start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$endIso = $End.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

foreach ($sub in $SubscriptionId) {
    Set-AzContext -SubscriptionId $sub | Out-Null
    # @rule AZ-RBAC-001 (and every Activity Log rule): full Activity Log for the window
    $events = Get-AzActivityLog -StartTime $Start -EndTime $End -MaxRecord 100000
    $events | ConvertTo-Json -Depth 20 | Set-Content -Path (Join-Path $OutputPath "activity-$sub.json") -Encoding utf8
    Write-Verbose "Activity Log $sub : $($events.Count) events"
}

Connect-MgGraph -Scopes 'AuditLog.Read.All', 'Directory.Read.All' -NoWelcome
# @rule AZ-ENTRA-001 Directory audits for the window
$audits = Get-MgAuditLogDirectoryAudit -All -Filter "activityDateTime ge $startIso and activityDateTime le $endIso"
@{ value = $audits } | ConvertTo-Json -Depth 20 | Set-Content -Path (Join-Path $OutputPath 'entra-audit.json') -Encoding utf8

# @rule AZ-SIGNIN-004 Service principal and managed identity sign-ins (beta endpoint)
foreach ($kind in @('servicePrincipal', 'managedIdentity')) {
    $filter = "createdDateTime ge $startIso and createdDateTime le $endIso and signInEventTypes/any(t: t eq '$kind')"
    $signIns = Get-MgBetaAuditLogSignIn -All -Filter $filter
    @{ value = $signIns } | ConvertTo-Json -Depth 20 | Set-Content -Path (Join-Path $OutputPath "entra-signins-$kind.json") -Encoding utf8
}
Write-Output "Export complete: $OutputPath. Hash the files before analysis (hcsec-hunt verify-evidence for collector output)."
