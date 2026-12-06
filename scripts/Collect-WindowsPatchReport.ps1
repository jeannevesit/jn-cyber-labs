#Requires -Version 5.1
<#
.SYNOPSIS
    Export applicable Windows software updates to a local JN Nexus report.
.DESCRIPTION
    Uses the configured Windows Update source (including WSUS where managed).
    This script queries updates and writes JSON. It never downloads or installs patches.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = (Join-Path $env:USERPROFILE 'windows-patch-report.json')
)

$ErrorActionPreference = 'Stop'
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'JN Nexus Windows Patch Collector'
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")

if ($result.ResultCode -ne 2) {
    throw "Windows Update did not complete successfully (result code $($result.ResultCode))."
}

$updates = @(
    for ($index = 0; $index -lt $result.Updates.Count; $index++) {
        $update = $result.Updates.Item($index)
        $kbIds = @(
            for ($kbIndex = 0; $kbIndex -lt $update.KBArticleIDs.Count; $kbIndex++) {
                [string]$update.KBArticleIDs.Item($kbIndex)
            }
        )
        [ordered]@{
            title = [string]$update.Title
            update_id = [string]$update.Identity.UpdateID
            kb_ids = $kbIds
            msrc_severity = [string]$update.MsrcSeverity
        }
    }
)

$report = [ordered]@{
    schema_version = 1
    hostname = [string]$env:COMPUTERNAME
    os_name = [string]$os.Caption
    os_version = [string]$os.Version
    collected_at = [DateTimeOffset]::UtcNow.ToString('o')
    updates = $updates
}

$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$json = ConvertTo-Json -InputObject $report -Depth 5
try {
    [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
} catch {
    throw "Could not write the report to '$path'. Use -OutputPath to choose a writable file. $($_.Exception.Message)"
}
Write-Output "Saved $($updates.Count) applicable updates to $path"
