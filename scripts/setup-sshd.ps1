<#
.SYNOPSIS
    Hardened OpenSSH server setup for Windows: key-only login, reachable only over Tailscale.

.DESCRIPTION
    Run in an elevated PowerShell, sitting at the PC or over Remote Desktop. Do not run it over SSH:
    it may restart sshd, which can drop your session.

    Safe to re-run:
      - Your public key is added to administrators_authorized_keys only if missing. Other keys are kept.
      - The new sshd_config is validated with "sshd -t" before it replaces the live one. If it is
        invalid, nothing is changed. sshd is restarted only when the config actually changed.
      - An existing "SSH via Tailscale only" firewall rule keeps its addresses. If
        scripts\devices.local.psd1 exists, allowed-devices.ps1 runs at the end to re-apply the device list.
      - The untouched Windows default config is kept in backups\sshd_config.default, and the current
        config is saved as backups\sshd_config.<timestamp>.bak before every change.

.PARAMETER PublicKeyPath
    File holding the one public key to authorize (a single line such as "ssh-ed25519 AAAA... me@laptop").
    Default: scripts\authorized_key.local.pub, which git ignores. The script refuses to run without it.

.PARAMETER User
    The only account allowed to log in over SSH. Default: the account running this script.
    It must be in the local Administrators group (keys are installed for administrators only).

.PARAMETER DryRun
    Validate everything and show what would change, without changing anything.

.PARAMETER AllowOverSsh
    Run even inside an SSH session. If sshd restarts your session may drop, and if sshd fails to start
    you are locked out until you can reach the PC another way.

.EXAMPLE
    .\scripts\setup-sshd.ps1 -DryRun
    .\scripts\setup-sshd.ps1 -PublicKeyPath C:\keys\laptop.pub
#>
[CmdletBinding()]
param(
    [string]$PublicKeyPath = (Join-Path $PSScriptRoot 'authorized_key.local.pub'),
    [string]$User = $env:USERNAME,
    [switch]$DryRun,
    [switch]$AllowOverSsh
)

$ErrorActionPreference = 'Stop'
$ssh       = Join-Path $env:ProgramData 'ssh'
$cfg       = Join-Path $ssh 'sshd_config'
$akf       = Join-Path $ssh 'administrators_authorized_keys'
$sshdExe   = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
$template  = Join-Path $env:WINDIR 'System32\OpenSSH\sshd_config_default'
$backups   = Join-Path (Split-Path $PSScriptRoot -Parent) 'backups'
$ruleName  = 'SSH via Tailscale only'
$tailnet   = '100.64.0.0/10', 'fd7a:115c:a1e0::/48'
$devices   = Join-Path $PSScriptRoot 'devices.local.psd1'
$KeyTypes  = 'ssh-ed25519', 'sk-ssh-ed25519@openssh.com', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384',
             'ecdsa-sha2-nistp521', 'sk-ecdsa-sha2-nistp256@openssh.com', 'ssh-rsa'

function Write-Step([string]$Text) { Write-Host "==> $Text" }
function Invoke-Change([string]$Description, [scriptblock]$Action) {
    if ($DryRun) { Write-Host "    [dry run] would $Description" } else { Write-Host "    $Description"; & $Action }
}

function Test-PublicKeyLine([string]$Line) {
    # "<type> <base64> [comment]" where the base64 blob really is a key of that type. Options prefixes are rejected.
    $parts = $Line.Trim() -split '\s+'
    if ($parts.Count -lt 2 -or $KeyTypes -cnotcontains $parts[0]) { return $false }   # key types are case-sensitive
    try { $blob = [Convert]::FromBase64String($parts[1]) } catch { return $false }
    if ($blob.Length -lt 8) { return $false }
    $len = ([int]$blob[0] -shl 24) -bor ([int]$blob[1] -shl 16) -bor ([int]$blob[2] -shl 8) -bor [int]$blob[3]
    if ($len -le 0 -or $len -gt $blob.Length - 4) { return $false }
    return ([Text.Encoding]::ASCII.GetString($blob, 4, $len) -ceq $parts[0])
}

function Test-SshdConfig([string]$Path) {
    # Runs "sshd -t -f <file>" and returns @{ Ok; Output }. A timeout counts as failure.
    # Output goes to temp files: with redirected pipes, Windows sshd never exits on an invalid config.
    $outFile = [IO.Path]::GetTempFileName(); $errFile = [IO.Path]::GetTempFileName()
    try {
        $p = Start-Process -FilePath $sshdExe -ArgumentList '-t', '-f', ('"{0}"' -f $Path) -NoNewWindow -PassThru `
            -RedirectStandardOutput $outFile -RedirectStandardError $errFile
        $null = $p.Handle   # keeps the handle open so ExitCode is available after exit
        if (-not $p.WaitForExit(30000)) { $p.Kill(); return @{ Ok = $false; Output = 'sshd -t timed out' } }
        $output = ('{0}{1}' -f (Get-Content $outFile -Raw), (Get-Content $errFile -Raw)).Trim()   # files are empty on success
        return @{ Ok = ($p.ExitCode -eq 0); Output = $output }
    } finally { Remove-Item $outFile, $errFile -ErrorAction SilentlyContinue }
}

# ---------- preflight (no changes) ----------

Write-Step 'Checking prerequisites'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script in an elevated PowerShell (Run as administrator).' }
if (-not (Test-Path $sshdExe)) { throw "OpenSSH Server is not installed ($sshdExe missing). Install it under Settings > System > Optional features." }

if (-not (Test-Path $PublicKeyPath)) {
    throw "No public key file at $PublicKeyPath. Put your client's public key (the .pub file) there, or pass -PublicKeyPath. This script never ships with a key, so nobody else's key gets installed by accident."
}
$keyLines = @(Get-Content $PublicKeyPath | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') })
if ($keyLines.Count -ne 1) { throw "$PublicKeyPath must contain exactly one public key line (found $($keyLines.Count))." }
$pub = $keyLines[0].Trim()
if (-not (Test-PublicKeyLine $pub)) { throw "$PublicKeyPath does not contain a valid OpenSSH public key. Make sure it is the .pub file, not the private key." }
Write-Host "    public key OK: $(($pub -split '\s+')[0]) ...$((($pub -split '\s+')[1]).Substring([Math]::Max(0, (($pub -split '\s+')[1]).Length - 12)))"

$User = $User.ToLowerInvariant()   # Windows OpenSSH matches AllowUsers against lowercase account names
if ($User -notmatch '^[a-z0-9._-]+$') { throw "User '$User' contains characters sshd's AllowUsers can't match safely. Pass -User with the plain account name." }
$admins = $null
try { $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544') }   # can fail on stale group entries; then skip the check
catch { Write-Warning "Could not read the Administrators group ($($_.Exception.Message)); skipping the membership check." }
if ($null -ne $admins -and -not ($admins | Where-Object { ($_.Name -split '\\')[-1] -eq $User })) {
    throw "User '$User' is not in the local Administrators group. This script installs keys for administrators only."
}

# Desired config. Compared with the live one so re-runs with no change never restart sshd.
$newConfig = @"
Port 22
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AllowUsers $User
MaxAuthTries 3
LoginGraceTime 30
Subsystem sftp sftp-server.exe
Match Group administrators
    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
"@
$current        = if (Test-Path $cfg) { (Get-Content $cfg -Raw) } else { $null }
$configChanged  = ($null -eq $current) -or (($current -replace "`r`n", "`n").Trim() -ne ($newConfig -replace "`r`n", "`n").Trim())
$hostKeysMissing = -not (Get-ChildItem $ssh -Filter 'ssh_host_*_key' -ErrorAction SilentlyContinue)
$svc            = Get-Service sshd
$needsRestart   = $configChanged -or $hostKeysMissing -or $svc.Status -ne 'Running'

if ($env:SSH_CONNECTION -and $needsRestart -and -not $AllowOverSsh -and -not $DryRun) {
    throw 'You are running this over SSH and sshd needs to (re)start, which can drop your session or lock you out if it fails. Run it at the PC or over Remote Desktop, try -DryRun first, or pass -AllowOverSsh to accept the risk.'
}

# ---------- 1. firewall first, so sshd is never reachable from outside Tailscale ----------

Write-Step 'Firewall'
$default = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
if ($default -and $default.Enabled -eq 'True') {
    Invoke-Change "disable the default 'OpenSSH SSH Server (sshd)' rule (allows any address)" { Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' }
}
$scoped = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
if ($scoped) {
    $addrs = ($scoped | Get-NetFirewallAddressFilter).RemoteAddress -join ', '
    Write-Host "    '$ruleName' already exists; keeping its addresses ($addrs)"
    if (@($scoped | Where-Object { $_.Enabled -ne 'True' }).Count) { Invoke-Change "enable '$ruleName'" { $scoped | Enable-NetFirewallRule } }
} else {
    Invoke-Change "create '$ruleName' (TCP 22 from Tailscale addresses only)" {
        New-NetFirewallRule -Name 'SSH-Tailscale-In' -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 22 `
            -RemoteAddress $tailnet -Action Allow -Profile Any | Out-Null
    }
}

# ---------- 2. host keys (first install only) ----------

if ($hostKeysMissing) {
    Write-Step 'Host keys'
    Invoke-Change 'start sshd once so Windows generates host keys, then stop it' {
        Set-Service sshd -StartupType Manual
        Start-Service sshd; Start-Sleep 2; Stop-Service sshd
        if (-not (Get-ChildItem $ssh -Filter 'ssh_host_*_key' -ErrorAction SilentlyContinue)) { throw 'sshd did not generate host keys.' }
    }
}

# ---------- 3. config: validate before replacing ----------

Write-Step 'sshd_config'
$stamped = $null   # backup of the live config taken in this run, used for automatic rollback
if ($configChanged) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('sshd_config.{0}.tmp' -f [guid]::NewGuid())
    Set-Content -Path $tmp -Value $newConfig -Encoding ascii
    try {
        if ($hostKeysMissing -and $DryRun) {
            Write-Host '    [dry run] skipping "sshd -t": host keys do not exist yet'
        } else {
            $check = Test-SshdConfig $tmp
            if (-not $check.Ok) { throw "New sshd_config failed validation; nothing was changed.`n$($check.Output)" }
            Write-Host '    new config passed "sshd -t"'
        }
        if (-not $DryRun) { New-Item -ItemType Directory -Force $backups | Out-Null }
        $pristine = Join-Path $backups 'sshd_config.default'
        if (-not (Test-Path $pristine)) {
            $source = if (Test-Path $template) { $template } else { $cfg }
            if (Test-Path $source) { Invoke-Change "save the Windows default config to $pristine" { Copy-Item $source $pristine } }
        }
        if (Test-Path $cfg) {
            $backupPath = Join-Path $backups ('sshd_config.{0}.bak' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
            Invoke-Change "back up the current config to $backupPath" { Copy-Item $cfg $backupPath }
            if (-not $DryRun) { $stamped = $backupPath }
        }
        Invoke-Change "write the hardened config to $cfg" { Copy-Item $tmp $cfg -Force }
    } finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
} else {
    Write-Host '    already up to date'
}

# ---------- 4. authorized key: add if missing, never replace ----------

Write-Step 'Authorized key'
$existingKeys = if (Test-Path $akf) { @([IO.File]::ReadAllLines($akf)) } else { @() }
$blobPart = ($pub -split '\s+')[1]
# Present if the key blob appears anywhere on a line, so an existing entry with options
# (for example from="...") is recognized and not widened by appending a bare copy.
$present = @($existingKeys | Where-Object { ($_.Trim() -split '\s+') -ccontains $blobPart }).Count -gt 0
if ($present) { Write-Host '    key already present' }
else {
    Invoke-Change "add the key to $akf (existing keys are kept)" {
        # Rewrite as whole lines so a file without a trailing newline can't merge the new key into the last line.
        [IO.File]::WriteAllLines($akf, [string[]](@($existingKeys) + $pub))
    }
}
Invoke-Change 'restrict the key file to SYSTEM and Administrators (sshd ignores it otherwise)' {
    # SIDs instead of names, so this works on any Windows language.
    icacls $akf /inheritance:r /grant '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $akf" }
}

# ---------- 5. service ----------

Write-Step 'sshd service'
if ($needsRestart) {
    Invoke-Change 'set sshd to start automatically and (re)start it' {
        Set-Service sshd -StartupType Automatic
        if ((Get-Service sshd).Status -eq 'Running') { Restart-Service sshd } else { Start-Service sshd }
        Start-Sleep 2
        if ((Get-Service sshd).Status -ne 'Running') {
            if ($stamped -and (Test-Path $stamped)) {
                Copy-Item $stamped $cfg -Force
                try { Start-Service sshd } catch { }
                throw "sshd did not start with the new config, so the previous config was restored from $stamped (sshd is now $((Get-Service sshd).Status)). Check: Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 20."
            }
            throw "sshd did not start. Check: Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 20. To roll back, copy the newest backups\sshd_config.*.bak over $cfg."
        }
    }
} else {
    if ($svc.StartType -ne 'Automatic') { Invoke-Change 'set sshd to start automatically' { Set-Service sshd -StartupType Automatic } }
    Write-Host '    running; no restart needed'
}

# ---------- 6. device allow-list ----------

if (Test-Path $devices) {
    Write-Step 'Device allow-list (allowed-devices.ps1)'
    & (Join-Path $PSScriptRoot 'allowed-devices.ps1') -DryRun:$DryRun
} else {
    Write-Host "`nNote: SSH is open to every device on your tailnet. To limit it to specific devices, see ADDING-A-DEVICE.md."
}
Write-Host "`nDone$(if ($DryRun) { ' (dry run, nothing changed)' })."
