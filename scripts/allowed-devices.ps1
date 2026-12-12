# Limits SSH, RDP and SMB on this PC to a short list of trusted devices.
# Run in an elevated PowerShell. Safe to re-run.
#
# The device list lives in scripts\devices.local.psd1 (private, not committed to git).
# Copy scripts\devices.example.psd1 to scripts\devices.local.psd1 and fill in your own addresses.
# To add or remove a device, edit that file and re-run this script. See ADDING-A-DEVICE.md.
#
# Windows Firewall rules only accept IP addresses, not names.
#  - Tailscale IPs are stable (they only change if you remove and re-add the device).
#  - LAN IPs come from the router's DHCP. Give each device a DHCP reservation on the router,
#    or the LAN address will go stale and access over the LAN will stop working.

$ErrorActionPreference = 'Stop'

$file = Join-Path $PSScriptRoot 'devices.local.psd1'
if (-not (Test-Path $file)) {
    throw "Missing $file. Copy devices.example.psd1 to devices.local.psd1 and fill it in."
}
$Devices = (Import-PowerShellDataFile $file).Devices
if (-not $Devices) { throw "No devices listed in $file. Refusing to continue (it would block everyone)." }

$tailscaleOnly   = @($Devices | ForEach-Object { $_.Tailscale } | ForEach-Object { $_ })
$tailscaleAndLan = $tailscaleOnly + @($Devices | ForEach-Object { $_.Lan } | ForEach-Object { $_ })
if (-not $tailscaleOnly) { throw "No Tailscale addresses listed. Refusing to continue." }

# SSH: Tailscale addresses only (no LAN access).
Set-NetFirewallRule -DisplayName 'SSH via Tailscale only' -RemoteAddress $tailscaleOnly

# RDP and SMB: Tailscale addresses plus the devices' LAN addresses.
$wide = 'Remote Desktop - User Mode (TCP-In)',
        'Remote Desktop - User Mode (UDP-In)',
        'File and Printer Sharing (Restrictive) (SMB-In)'
foreach ($rule in $wide) { Set-NetFirewallRule -DisplayName $rule -RemoteAddress $tailscaleAndLan }

# Show the result.
foreach ($rule in @('SSH via Tailscale only') + $wide) {
    $addr = (Get-NetFirewallRule -DisplayName $rule | Get-NetFirewallAddressFilter).RemoteAddress | Select-Object -Unique
    "{0,-52} -> {1}" -f $rule, ($addr -join ', ')
}
