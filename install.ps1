# AmnShield Windows Service Installer
# MUST BE RUN AS ADMINISTRATOR
#cd d:\Projects\AmnShield_flutter
#Set-ExecutionPolicy Bypass -Scope Process -Force
#.\install.ps1

$ErrorActionPreference = "Stop"

# Define Paths
$installDir = "C:\ProgramData\AmnShield"
$daemonSource = Join-Path $PSScriptRoot "guardian-service\AmnShieldGuardian.exe"
$daemonTarget = Join-Path $installDir "AmnShieldGuardian.exe"
$serviceName = "AmnShieldGuardian"

# Check admin privileges
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator! Please reopen PowerShell with admin privileges."
    exit 1
}

Write-Host "=== Installing AmnShield Guardian Service ===" -ForegroundColor Cyan

# 1. Create directory if not exists
if (-not (Test-Path $installDir)) {
    New-Item -ItemType Directory -Path $installDir | Out-Null
    Write-Host "Created installation folder: $installDir" -ForegroundColor Green
}

# 2. Grant Modify permissions to Users group so the Flutter app can read/write configs without UAC
Write-Host "Configuring folder permissions..." -ForegroundColor Yellow
icacls $installDir /grant "Users:(OI)(CI)(M)" /T | Out-Null

# 3. Stop existing service if running
if (Get-Service $serviceName -ErrorAction SilentlyContinue) {
    Write-Host "Stopping existing service..." -ForegroundColor Yellow
    Stop-Service $serviceName -Force -ErrorAction SilentlyContinue
    # Give it a moment to release file handles
    Start-Sleep -Seconds 2
}

# 4. Copy daemon executable
if (-not (Test-Path $daemonSource)) {
    Write-Error "Source daemon file not found at: $daemonSource. Please build the C# service first."
    exit 1
}
Copy-Item $daemonSource $daemonTarget -Force
Write-Host "Copied Guardian service executable to: $daemonTarget" -ForegroundColor Green

# 5. Create service if not exists
if (-not (Get-Service $serviceName -ErrorAction SilentlyContinue)) {
    Write-Host "Registering service in Windows Service Control Manager..." -ForegroundColor Yellow
    sc.exe create $serviceName binPath= "$daemonTarget" start= auto obj= "NT AUTHORITY\SYSTEM" | Out-Null
}

# 6. Start service
Write-Host "Starting AmnShield Guardian service..." -ForegroundColor Yellow
Start-Service $serviceName
Write-Host "Service started successfully!" -ForegroundColor Green

# 7. Create a default config.json and enforcement.json if not exists
$configPath = Join-Path $installDir "config.json"
if (-not (Test-Path $configPath)) {
    $defaultConfig = @{
        banned_apps = @()
        banned_domains = @()
        focus_mode_active = $true
    } | ConvertTo-Json
    [IO.File]::WriteAllText($configPath, $defaultConfig)
    Write-Host "Initialized default config.json" -ForegroundColor Green
}

$enforcementPath = Join-Path $installDir "enforcement.json"
if (-not (Test-Path $enforcementPath)) {
    $defaultEnforcement = @{
        extension_enforced = $true
    } | ConvertTo-Json
    [IO.File]::WriteAllText($enforcementPath, $defaultEnforcement)
    Write-Host "Initialized default enforcement.json" -ForegroundColor Green
}

# 8. Register Browser Extension Policies (Chrome & Edge via ExtensionSettings)
try {
    Write-Host "Configuring Chrome & Edge browser extension policy..." -ForegroundColor Yellow
    Add-Type -AssemblyName System.Web.Extensions
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer

    $chromeId = "llbdoeiphjhnjlohogddiignodbmlomo"
    $chromeUrl = "https://clients2.google.com/service/update2/crx"
    $edgeId = "efdpcgkjbapgkncdgnimpeddblnhbaac"
    $edgeUrl = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"

    $targets = @(
        @{ Path = "HKLM:\SOFTWARE\Policies\Google\Chrome"; ExtId = $chromeId; UpdateUrl = $chromeUrl; RemoveIds = @() },
        @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"; ExtId = $edgeId; UpdateUrl = $edgeUrl; RemoveIds = @($chromeId) }
    )

    foreach ($t in $targets) {
        $flPath = "$($t.Path)\ExtensionInstallForcelist"
        if (Test-Path $flPath) {
            $props = Get-ItemProperty -Path $flPath -ErrorAction SilentlyContinue
            if ($props) {
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -notlike "PS*" -and $p.Value -is [string]) {
                        if ($p.Value.StartsWith("$chromeId;", [System.StringComparison]::OrdinalIgnoreCase) -or
                            $p.Value.StartsWith("$edgeId;", [System.StringComparison]::OrdinalIgnoreCase)) {
                            Remove-ItemProperty -Path $flPath -Name $p.Name -ErrorAction SilentlyContinue
                        }
                    }
                }
            }
        }

        if (-not (Test-Path $t.Path)) { New-Item -Path $t.Path -Force | Out-Null }
        $map = @{}
        $existing = (Get-ItemProperty -Path $t.Path -Name "ExtensionSettings" -ErrorAction SilentlyContinue).ExtensionSettings
        if ($existing) {
            try {
                $parsed = $ser.DeserializeObject($existing)
                if ($parsed -is [System.Collections.IDictionary]) {
                    foreach ($k in $parsed.Keys) { $map[$k] = $parsed[$k] }
                }
            } catch {}
        }
        foreach ($rid in $t.RemoveIds) {
            if ($map.ContainsKey($rid)) { $map.Remove($rid) | Out-Null }
        }
        $map[$t.ExtId] = @{
            installation_mode = "force_installed"
            update_url = $t.UpdateUrl
            toolbar_pin = "force_pinned"
        }
        Set-ItemProperty -Path $t.Path -Name "ExtensionSettings" -Value ($ser.Serialize($map)) -Type String -Force
    }
    Write-Host "Registered Chrome & Edge ExtensionSettings force-install policies!" -ForegroundColor Green
} catch {
    Write-Host "Warning: Failed to set browser extension policies. Extension can still be added manually." -ForegroundColor Yellow
}

Write-Host "=== AmnShield Guardian Suite Installation Complete ===" -ForegroundColor Green
