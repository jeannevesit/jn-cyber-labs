<#
.SYNOPSIS
    JN Sentinel Standalone Defensive Host Scanner for Windows (Zero Dependencies).
.DESCRIPTION
    Audits Windows Firewall, Microsoft Defender Real-Time Protection, SMBv1, BitLocker,
    local listening TCP ports, and outdated winget packages. Saves a JSON report and
    optionally pushes it to a JN Nexus AI console.
.EXAMPLE
    .\jn-sentinel-windows.ps1
    .\jn-sentinel-windows.ps1 -PushUrl "http://192.168.1.183:8000"
#>
[CmdletBinding()]
param(
    [string]$PushUrl = "",
    [string]$OutputPath = ""
)

$ErrorActionPreference = "SilentlyContinue"

$hostname = $env:COMPUTERNAME
$osInfo = Get-CimInstance Win32_OperatingSystem
$arch = $env:PROCESSOR_ARCHITECTURE
$now = (Get-Date).ToUniversalTime().ToString("o")
$localIp = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } | Select-Object -First 1 -ExpandProperty IPAddress)
if (-not $localIp) { $localIp = "127.0.0.1" }

$findings = @()
$remediations = @()
$osPkgsFlagged = 0

function Add-Finding($title, $severity, $description, $recommendation, $destination = $null, $protocol = $null) {
    $script:findings += @{
        tool           = "jn-sentinel"
        title          = $title
        severity       = $severity
        description    = $description
        source         = $hostname
        destination    = $destination
        protocol       = $protocol
        evidence       = @{}
        recommendation = $recommendation
        timestamp      = $now
    }
}

Write-Host "[JN Sentinel Windows] Scanning $hostname ($($osInfo.Caption) $arch)..." -ForegroundColor Cyan

# 1. Windows Firewall profiles
$profiles = Get-NetFirewallProfile
foreach ($prof in $profiles) {
    if ($prof.Enabled -eq $false) {
        Add-Finding "Windows Firewall profile '$($prof.Name)' is disabled" "high" `
            "Firewall profile '$($prof.Name)' is turned OFF on $hostname." `
            "Enable profile via: Set-NetFirewallProfile -Profile $($prof.Name) -Enabled True"
    }
}

# 2. Microsoft Defender
$defender = Get-MpComputerStatus
if ($defender -and $defender.RealTimeProtectionEnabled -eq $false) {
    Add-Finding "Windows Defender Real-Time Protection disabled" "critical" `
        "Microsoft Defender Real-Time Protection is OFF on $hostname." `
        "Re-enable Real-Time Protection in Windows Security immediately."
}

# 3. Legacy SMBv1 check
$smb = Get-SmbServerConfiguration
if ($smb -and $smb.EnableSMB1Protocol -eq $true) {
    Add-Finding "Legacy SMBv1 protocol enabled on Windows" "critical" `
        "SMBv1 is deprecated and exposed to severe legacy vulnerabilities." `
        "Disable SMBv1 via: Set-SmbServerConfiguration -EnableSMB1Protocol `$false -Force"
}

# 4. BitLocker encryption check (C:)
$bl = Get-BitLockerVolume -MountPoint "C:"
if ($bl -and $bl.ProtectionStatus -ne "On") {
    Add-Finding "BitLocker disk encryption is OFF on C:" "high" `
        "System drive C: is not protected by BitLocker full-disk encryption." `
        "Enable BitLocker encryption on the system volume."
}

# 5. Risky listening TCP ports on 0.0.0.0 / ::
$riskyPorts = @{
    21   = @("FTP", "high", "Disable FTP and migrate to SFTP.")
    23   = @("Telnet", "critical", "Disable Telnet immediately and enforce SSH.")
    445  = @("SMB", "high", "Restrict SMB to segmented internal VLANs and enforce SMBv3 signing.")
    3306 = @("MySQL", "high", "Bind MySQL to localhost or private subnet.")
    3389 = @("RDP", "high", "Restrict RDP behind VPN/Zero Trust and require NLA + MFA.")
    5432 = @("PostgreSQL", "high", "Bind PostgreSQL to localhost or private subnet.")
    6379 = @("Redis", "critical", "Bind Redis to 127.0.0.1 and require AUTH.")
}
$listeners = Get-NetTCPConnection -State Listen
$seenPorts = @{}
foreach ($conn in $listeners) {
    $port = [int]$conn.LocalPort
    $addr = [string]$conn.LocalAddress
    if ($riskyPorts.ContainsKey($port) -and ($addr -eq "0.0.0.0" -or $addr -eq "::") -and -not $seenPorts.ContainsKey($port)) {
        $seenPorts[$port] = $true
        $meta = $riskyPorts[$port]
        Add-Finding "Sensitive service '$($meta[0])' listening on all interfaces (:$port)" $meta[1] `
            "Windows host $hostname exposes port $port ($($meta[0])) on $addr." `
            $meta[2] "${addr}:${port}" "TCP"
    }
}

# 6. Outdated winget packages (if winget exists)
if (Get-Command winget -ErrorAction SilentlyContinue) {
    $wingetOut = & winget upgrade --accept-source-agreements 2>$null
    foreach ($line in $wingetOut) {
        $parts = ($line.Trim() -split "\s{2,}")
        if ($parts.Length -ge 4 -and $parts[1] -match "^[A-Za-z0-9._+-]+\.[A-Za-z0-9._+-]+$") {
            $pkgId = $parts[1]
            $osPkgsFlagged += 1
            Add-Finding "Outdated Windows package: $pkgId" "low" `
                "winget reports an update for '$pkgId' ($($parts[2]) -> $($parts[3]))." `
                "Upgrade via: winget upgrade --id $pkgId --exact"
            $remediations += @{
                id              = "winget-upgrade-$pkgId"
                title           = "Upgrade Windows package '$pkgId'"
                ecosystem       = "winget"
                package         = $pkgId
                command         = @("winget", "upgrade", "--id", $pkgId, "--exact", "--accept-package-agreements")
                display_command = "winget upgrade --id $pkgId --exact"
                requires_admin  = $false
                auto_applicable = $true
                risk_note       = "Upgrades package via winget."
            }
        }
    }
}

$report = @{
    host = @{
        hostname       = $hostname
        os_name        = "Windows"
        os_release     = $osInfo.Caption
        os_version     = $osInfo.Version
        architecture   = $arch
        python_version = "powershell-native"
        local_ip       = $localIp
    }
    scanned_at              = $now
    checked_python_packages = 0
    checked_os_packages     = $osPkgsFlagged
    cve_lookup_enabled      = $false
    findings                = $findings
    remediations            = $remediations
}

if (-not $OutputPath) {
    $OutputPath = Join-Path (Get-Location) "jn-sentinel-report-$hostname.json"
}

$jsonBody = $report | ConvertTo-Json -Depth 8
$jsonBody | Set-Content -Path $OutputPath -Encoding UTF8

Write-Host "Summary: $($findings.Count) finding(s), $($remediations.Count) remediation(s)." -ForegroundColor Yellow
foreach ($f in $findings) {
    Write-Host "  [$($f.severity.ToUpper())] $($f.title)"
}
Write-Host "Saved report: $OutputPath" -ForegroundColor Green

if ($PushUrl) {
    $endpoint = "$($PushUrl.TrimEnd('/'))/api/sentinel/ingest"
    try {
        $resp = Invoke-RestMethod -Uri $endpoint -Method Post -ContentType "application/json" -Body $jsonBody -TimeoutSec 15
        Write-Host "[OK] Pushed report to $endpoint ($($resp.findings) findings)." -ForegroundColor Green
    } catch {
        Write-Error "Failed to push report to $endpoint : $_"
        exit 1
    }
}
