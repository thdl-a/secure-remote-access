# Hardened OpenSSH server setup: key-only login, reachable only from the Tailscale range.
# Run in an elevated PowerShell. Safe to re-run. Does NOT touch the VS Code tunnel service.

$ErrorActionPreference = 'Stop'
$ssh = 'C:\ProgramData\ssh'
$cfg = "$ssh\sshd_config"
$akf = "$ssh\administrators_authorized_keys"
$pub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGnO558ts2G9bwbtW3YGRaMW2t1QzBS91eO/4vVndHWm github'
$sshUser = $env:USERNAME   # the only account allowed to log in over SSH; change if needed
$backups = Join-Path $PSScriptRoot 'backups'
New-Item -ItemType Directory -Force $backups | Out-Null

# 1. Start once so Windows generates host keys and the default config, then stop.
Set-Service sshd -StartupType Manual
Start-Service sshd; Start-Sleep 2; Stop-Service sshd

# 2. Back up the default config.
Copy-Item $cfg "$backups\sshd_config.default" -Force

# 3. Write the hardened config.
@"
Port 22
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AllowUsers $sshUser
MaxAuthTries 3
LoginGraceTime 30
Subsystem sftp sftp-server.exe
Match Group administrators
    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
"@ | Set-Content -Path $cfg -Encoding ascii

# 4. Install the Mac's public key with strict permissions (sshd rejects loose ACLs).
Set-Content -Path $akf -Value $pub -Encoding ascii
icacls $akf /inheritance:r | Out-Null
icacls $akf /grant "SYSTEM:(F)" "BUILTIN\Administrators:(F)" | Out-Null

# 5. Firewall: disable the "Any" rule, allow port 22 only from Tailscale addresses (all profiles).
Get-NetFirewallRule -DisplayName 'OpenSSH SSH Server (sshd)' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
Remove-NetFirewallRule -DisplayName 'SSH via Tailscale only' -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName 'SSH via Tailscale only' -Direction Inbound -Protocol TCP -LocalPort 22 `
    -RemoteAddress '100.64.0.0/10','fd7a:115c:a1e0::/48' -Action Allow -Profile Any | Out-Null

# 6. Validate config, then enable and start sshd.
& "C:\Windows\System32\OpenSSH\sshd.exe" -t
Set-Service sshd -StartupType Automatic
Start-Service sshd
Get-Service sshd | Select-Object Name, Status, StartType
