<#
.SYNOPSIS
    Limits SSH, Remote Desktop and file sharing (SMB) on this PC to a short list of trusted devices.

.DESCRIPTION
    Run in an elevated PowerShell. Safe to re-run. Reads the device list from a private file
    (default: scripts\devices.local.psd1, git-ignored; see devices.example.psd1 for the format), then:

      1. Validates every address. Tailscale addresses must be single tailnet IPs; LAN addresses must be
         single private IPs. Ranges, keywords such as Any or LocalSubnet, and malformed values are rejected.
      2. Finds every enabled inbound allow rule for SSH (TCP 22), RDP (TCP/UDP 3389) and SMB (TCP 139/445).
         Rules are matched by protocol and port, not by name, so this works on any Windows language and
         also catches copies of built-in rules.
      3. Limits SSH to the devices' Tailscale addresses, and RDP/SMB to their Tailscale and LAN addresses.
      4. Adds block rules for traffic to this PC's Tailscale addresses from anything except the listed devices,
         covering TCP 22/135/139/445/3389, UDP 3389, RDP shadowing and the print spooler. This is needed because
         the Tailscale client installs "Tailscale-In" rules that allow ALL inbound traffic to this PC's Tailscale
         addresses from any source; block rules take precedence over allow rules in Windows Firewall.
      5. Audits related rules that can still expose these services (RDP shadowing, print spooler RPC,
         rules that allow every port) and lists any that are not limited to your devices.

    Windows Firewall rules only accept IP addresses, not names. Tailscale addresses are stable. LAN
    addresses come from the router's DHCP, so give each device a DHCP reservation on the router.

.PARAMETER DevicesFile
    Path to the device list. Default: devices.local.psd1 next to this script.

.PARAMETER DryRun
    Validate and show what would change, without changing anything.

.PARAMETER IncludeRelated
    Also limit the related rules found by the audit (same rule group as a managed rule, RDP shadowing,
    print spooler) to your devices. Rules that allow every port, such as Tailscale's own, are never changed.

.PARAMETER Force
    Skip the safety check that refuses to cut off the SSH session this script is running in.

.EXAMPLE
    .\scripts\allowed-devices.ps1 -DryRun
    .\scripts\allowed-devices.ps1
#>
[CmdletBinding()]
param(
    [string]$DevicesFile = (Join-Path $PSScriptRoot 'devices.local.psd1'),
    [switch]$DryRun,
    [switch]$IncludeRelated,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Numerics
$BigInt = [System.Numerics.BigInteger]

$TailnetPrefixes = '100.64.0.0/10', 'fd7a:115c:a1e0::/48'
$LanPrefixes     = '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7', 'fe80::/10'
# Block rules for traffic to this PC's Tailscale addresses from anything except the listed devices.
# Ports: SSH 22, RPC endpoint mapper 135 (print spooler), SMB 139/445, RDP 3389. Programs: RDP shadowing, print spooler.
$BlockTcpPorts = '22', '135', '139', '445', '3389'
$BlockRules = @(
    @{ Name = 'SRA-Block-Tailnet-TCP'; DisplayName = 'Block non-listed tailnet devices (TCP)'; Protocol = 'TCP'; Ports = $BlockTcpPorts }
    @{ Name = 'SRA-Block-Tailnet-UDP'; DisplayName = 'Block non-listed tailnet devices (UDP)'; Protocol = 'UDP'; Ports = @('3389') }
    @{ Name = 'SRA-Block-Tailnet-RdpShadow'; DisplayName = 'Block non-listed tailnet devices (RDP shadowing)'; Protocol = 'TCP'; Program = '%SystemRoot%\system32\RdpSa.exe' }
    @{ Name = 'SRA-Block-Tailnet-Spooler'; DisplayName = 'Block non-listed tailnet devices (print spooler)'; Protocol = 'TCP'; Program = '%SystemRoot%\system32\spoolsv.exe' }
    @{ Name = 'SRA-Block-Tailnet-SpoolWorker'; DisplayName = 'Block non-listed tailnet devices (print spooler worker)'; Protocol = 'TCP'; Program = '%SystemRoot%\system32\spoolsvworker.exe' }
)
$RelatedPrograms = 'RdpSa.exe', 'spoolsv.exe', 'spoolsvworker.exe'

# ---------- address helpers ----------

function ConvertTo-StrictIp([string]$Text) {
    # Accepts exactly one IPv4 (dotted quad) or IPv6 address. Rejects ranges, CIDR, zones, shorthand like "10.1",
    # and leading zeros like "100.064.1.1" (which Windows would read as octal).
    $s = "$Text".Trim()
    $ip = $null
    if ($s -match '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$') {
        if ([System.Net.IPAddress]::TryParse($s, [ref]$ip)) { return $ip }
    } elseif ($s -match '^[0-9A-Fa-f:]+$' -and $s.Contains(':')) {
        if ([System.Net.IPAddress]::TryParse($s, [ref]$ip) -and $ip.AddressFamily -eq 'InterNetworkV6') { return $ip }
    }
    return $null
}

function ConvertTo-BigInt([System.Net.IPAddress]$Ip) {
    $bytes = $Ip.GetAddressBytes()
    [array]::Reverse($bytes)
    return $BigInt::new([byte[]]($bytes + [byte]0))   # trailing 0 keeps the value positive
}

function ConvertFrom-BigInt($Value, [System.Net.Sockets.AddressFamily]$Family) {
    $len = 4; if ($Family -eq 'InterNetworkV6') { $len = 16 }
    $raw = $Value.ToByteArray()
    $bytes = New-Object byte[] $len
    [array]::Copy($raw, $bytes, [Math]::Min($raw.Length, $len))
    [array]::Reverse($bytes)
    return [System.Net.IPAddress]::new($bytes)
}

function Get-PrefixBounds([string]$Cidr) {
    $addr, $len = $Cidr -split '/'
    $ip = [System.Net.IPAddress]::Parse($addr)
    $bits = 32; if ($ip.AddressFamily -eq 'InterNetworkV6') { $bits = 128 }
    $size = $BigInt::Pow(2, $bits - [int]$len)
    $n = ConvertTo-BigInt $ip
    $start = $BigInt::Subtract($n, $BigInt::Remainder($n, $size))
    [pscustomobject]@{ Family = $ip.AddressFamily; Start = $start; End = $BigInt::Subtract($BigInt::Add($start, $size), 1) }
}

function Test-InPrefixes([System.Net.IPAddress]$Ip, [string[]]$Cidrs) {
    $n = ConvertTo-BigInt $Ip
    foreach ($c in $Cidrs) {
        $p = Get-PrefixBounds $c
        if ($p.Family -eq $Ip.AddressFamily -and $n -ge $p.Start -and $n -le $p.End) { return $true }
    }
    return $false
}

function Format-Range($Start, $End, $Family) {
    $a = ConvertFrom-BigInt $Start $Family
    if ($Start -eq $End) { return $a.ToString() }
    return '{0}-{1}' -f $a, (ConvertFrom-BigInt $End $Family)
}

function Get-ExcludedRanges([string]$Cidr, [System.Net.IPAddress[]]$Keep) {
    # Every address in $Cidr except the ones in $Keep, as firewall-ready "start-end" ranges.
    $p = Get-PrefixBounds $Cidr
    $inside = @($Keep | Where-Object { $_.AddressFamily -eq $p.Family } | ForEach-Object { ConvertTo-BigInt $_ } |
        Where-Object { $_ -ge $p.Start -and $_ -le $p.End } | Sort-Object -Unique)
    $ranges = @()
    $cursor = $p.Start
    foreach ($n in $inside) {
        if ($n -gt $cursor) { $ranges += Format-Range $cursor ($BigInt::Subtract($n, 1)) $p.Family }
        $cursor = $BigInt::Add($n, 1)
    }
    if ($cursor -le $p.End) { $ranges += Format-Range $cursor $p.End $p.Family }
    return $ranges
}

function Test-PortListContains($PortList, [int]$Port) {
    foreach ($entry in @($PortList)) {
        if ($entry -match '^\d+$' -and [int]$entry -eq $Port) { return $true }
        if ($entry -match '^(\d+)-(\d+)$' -and $Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return $true }
    }
    return $false
}

function Test-AllWithin($Addresses, [string[]]$Allowed) {
    # True when the rule's remote addresses are only addresses from our allow-list.
    $set = @{}; foreach ($a in $Allowed) { $set[([System.Net.IPAddress]::Parse($a)).ToString()] = $true }
    foreach ($a in @($Addresses)) {
        $ip = ConvertTo-StrictIp ($a -replace '/(32|128)$', '')
        if (-not $ip -or -not $set.ContainsKey($ip.ToString())) { return $false }
    }
    return $true
}

# ---------- 1. load and validate the device list ----------

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script in an elevated PowerShell (Run as administrator).' }

if (-not (Test-Path $DevicesFile)) {
    throw "Missing $DevicesFile. Copy devices.example.psd1 to devices.local.psd1 and fill it in."
}
$Devices = @((Import-PowerShellDataFile $DevicesFile).Devices)
if ($Devices.Count -eq 0) { throw "No devices listed in $DevicesFile. Refusing to continue (it would block everyone)." }

function Get-List($Value) { return @(@($Value) | Where-Object { $null -ne $_ }) }   # a missing key means "none"

$problems = @()
$tailscaleIps = @(); $lanIps = @()
foreach ($d in $Devices) {
    $name = "$($d.Name)"
    if (-not $name.Trim()) { $problems += 'A device has no Name.'; $name = '(unnamed)' }
    if ((Get-List $d.Tailscale).Count -eq 0) { $problems += "${name}: needs at least one Tailscale address." }
    foreach ($a in (Get-List $d.Tailscale)) {
        $ip = ConvertTo-StrictIp $a
        if (-not $ip) { $problems += "${name}: Tailscale entry '$a' is not a single IP address." }
        elseif (-not (Test-InPrefixes $ip $TailnetPrefixes)) { $problems += "${name}: '$a' is not a Tailscale address (expected 100.64.0.0/10 or fd7a:115c:a1e0::/48)." }
        else { $tailscaleIps += $ip }
    }
    foreach ($a in (Get-List $d.Lan)) {
        $ip = ConvertTo-StrictIp $a
        if (-not $ip) { $problems += "${name}: LAN entry '$a' is not a single IP address." }
        elseif (-not (Test-InPrefixes $ip $LanPrefixes)) { $problems += "${name}: '$a' is not a private LAN address (10.x, 172.16-31.x, 192.168.x, fc00::/7, fe80::/10)." }
        else { $lanIps += $ip }
    }
}
if ($problems) { throw ("Device list has problems, nothing was changed:`n  - " + ($problems -join "`n  - ")) }

$tailscaleOnly   = @($tailscaleIps | ForEach-Object { $_.ToString() } | Select-Object -Unique)
$tailscaleAndLan = @(@($tailscaleOnly) + @($lanIps | ForEach-Object { $_.ToString() }) | Select-Object -Unique)

# ---------- 2. find the rules ----------

$rules   = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True)
$portIdx = @{}; Get-NetFirewallPortFilter -All        | ForEach-Object { $portIdx[$_.InstanceID] = $_ }
$addrIdx = @{}; Get-NetFirewallAddressFilter -All     | ForEach-Object { $addrIdx[$_.InstanceID] = $_ }
$appIdx  = @{}; Get-NetFirewallApplicationFilter -All | ForEach-Object { $appIdx[$_.InstanceID] = $_ }
$svcIdx  = @{}; Get-NetFirewallServiceFilter -All     | ForEach-Object { $svcIdx[$_.InstanceID] = $_ }

$managed = foreach ($r in $rules) {
    $pf = $portIdx[$r.Name]; if (-not $pf) { continue }
    $ssh = $pf.Protocol -eq 'TCP' -and (Test-PortListContains $pf.LocalPort 22)
    $rdp = $pf.Protocol -in 'TCP', 'UDP' -and (Test-PortListContains $pf.LocalPort 3389)
    $smb = $pf.Protocol -eq 'TCP' -and ((Test-PortListContains $pf.LocalPort 445) -or (Test-PortListContains $pf.LocalPort 139))
    if (-not ($ssh -or $rdp -or $smb)) { continue }
    $service = if ($ssh) { 'SSH' } elseif ($rdp) { 'RDP' } else { 'SMB' }
    $target  = if ($ssh) { $tailscaleOnly } else { $tailscaleAndLan }   # SSH: never from the LAN
    [pscustomobject]@{ Rule = $r; Service = $service; Target = $target }
}
$managed = @($managed)
if (-not ($managed | Where-Object Service -eq 'SSH')) { Write-Warning 'No enabled inbound rule for SSH (TCP 22) was found. Run setup-sshd.ps1 first if you use SSH.' }

# The block rules mirror Tailscale's own "Tailscale-In" rules: they match traffic TO this PC's Tailscale
# addresses, from ANY source except the listed devices and this PC itself. Matching on the destination (not on
# the tailnet source prefixes) also covers packets a tailnet subnet router or exit node delivers from
# non-tailnet source addresses.
$selfIps = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { ConvertTo-StrictIp $_.IPAddress } |
    Where-Object { $_ -and (Test-InPrefixes $_ $TailnetPrefixes) })
$selfStrings = @($selfIps | ForEach-Object { $_.ToString() } | Select-Object -Unique)
$keep = @($tailscaleIps) + $selfIps
$blockRanges = @(foreach ($c in '0.0.0.0/0', '::/0') { Get-ExcludedRanges $c $keep })
if ($selfStrings.Count -eq 0) {
    Write-Warning 'Tailscale is not connected (no tailnet address on this PC), so the tailnet block rules cannot be updated. Existing block rules are left as they are. Re-run once Tailscale is up.'
}

# ---------- safety check: don't cut off any open SSH session (including the one running this script) ----------

function ConvertTo-ClientIp([string]$Text) {
    $t = ("$Text".Trim()) -replace '%.*$', ''                          # drop an IPv6 zone like %5
    if ($t -match '^::ffff:(\d+\.\d+\.\d+\.\d+)$') { $t = $Matches[1] } # IPv4-mapped IPv6
    return ConvertTo-StrictIp $t
}
if (-not $Force) {
    $clients = @()
    if ($env:SSH_CONNECTION) { $clients += ($env:SSH_CONNECTION -split '\s+')[0] }
    $clients += @(Get-NetTCPConnection -LocalPort 22 -State Established -ErrorAction SilentlyContinue | ForEach-Object { $_.RemoteAddress })
    foreach ($c in @($clients | Where-Object { $_ } | Select-Object -Unique)) {
        $ip = ConvertTo-ClientIp $c
        if (-not $ip) { throw "Could not read the address of the open SSH session from '$c', so it is not safe to continue. Run this at the PC, or use -Force at your own risk." }
        if ([System.Net.IPAddress]::IsLoopback($ip)) { continue }   # local sessions are not affected by the firewall
        if ($tailscaleOnly -notcontains $ip.ToString()) {
            throw "An SSH session from $ip is open, and that address is not one of the listed Tailscale addresses. Applying this would cut it off. Add that device to the list, or run with -Force at your own risk."
        }
    }
}

# ---------- 3 + 4. apply ----------

$mode = if ($DryRun) { '[dry run] would set' } else { 'set' }
Write-Host "`nAllowed devices: $(($Devices | ForEach-Object { $_.Name }) -join ', ')"
foreach ($m in $managed) {
    if (-not $DryRun) { Set-NetFirewallRule -Name $m.Rule.Name -RemoteAddress $m.Target }
    Write-Host ('{0} {1,-4} {2} [{3}] -> {4}' -f $mode, $m.Service, $m.Rule.DisplayName, $m.Rule.Name, ($m.Target -join ', '))
}
Write-Verbose ("Block rules: destination $($selfStrings -join ', '); blocked sources:`n  " + ($blockRanges -join "`n  "))

if ($selfStrings.Count -gt 0) {
    foreach ($b in $BlockRules) {
        $what = if ($b.Ports) { "{0} ports {1}" -f $b.Protocol, ($b.Ports -join ',') } else { "{0} for {1}" -f $b.Protocol, (Split-Path $b.Program -Leaf) }
        if (-not $DryRun) {
            # Recreated each run so every property (ports, program, addresses) exactly matches this version.
            Remove-NetFirewallRule -Name $b.Name -ErrorAction SilentlyContinue
            $params = @{
                Name = $b.Name; DisplayName = $b.DisplayName; Direction = 'Inbound'; Action = 'Block'; Profile = 'Any'
                Protocol = $b.Protocol; LocalAddress = $selfStrings; RemoteAddress = $blockRanges
                Description = 'Created by secure-remote-access/scripts/allowed-devices.ps1. Blocks traffic to this PC''s Tailscale addresses from anything except the listed devices.'
            }
            if ($b.Ports)   { $params.LocalPort = $b.Ports }
            if ($b.Program) { $params.Program = $b.Program }
            New-NetFirewallRule @params | Out-Null
        }
        Write-Host ('{0} BLOCK {1} to this PC''s Tailscale addresses from everything except the listed devices and this PC' -f $mode, $what)
    }
}

# ---------- 5. audit related rules ----------

$managedNames  = @($managed | ForEach-Object { $_.Rule.Name })
$managedGroups = @($managed | ForEach-Object { $_.Rule.Group } | Where-Object { $_ } | Select-Object -Unique)

$findings = foreach ($r in $rules) {
    if ($managedNames -contains $r.Name) { continue }
    $pf = $portIdx[$r.Name]; $af = $addrIdx[$r.Name]; $app = $appIdx[$r.Name]; $svc = $svcIdx[$r.Name]
    if ($pf -and $pf.Protocol -match '^(ICMPv4|ICMPv6|1|58)$') { continue }   # ping and similar, not a service
    if ($af -and (Test-AllWithin $af.RemoteAddress $tailscaleAndLan)) { continue }   # already limited

    $program = if ($app) { "$($app.Program)" } else { 'Any' }
    $leaf = if ($program -ne 'Any') { Split-Path $program -Leaf } else { '' }
    # Rules with an Owner (Store/app-container rules) only apply to sandboxed apps, never to sshd, SMB or RDP.
    $allPorts = $pf -and $pf.Protocol -in 'Any', 'TCP', 'UDP' -and (@($pf.LocalPort) -contains 'Any') -and
                $program -eq 'Any' -and -not $r.Owner -and -not ($app -and $app.Package) -and
                (-not $svc -or $svc.Service -eq 'Any')

    $reason = $null
    if ($r.Group -and $managedGroups -contains $r.Group) { $reason = 'same group as a managed rule' }
    elseif ($RelatedPrograms -contains $leaf)            { $reason = "serves RDP or printing ($leaf)" }
    elseif ($allPorts)                                   { $reason = 'allows every port and program' }
    if (-not $reason) { continue }

    $localAddrs = @($af.LocalAddress)
    $tailnetOnly = $localAddrs -notcontains 'Any' -and -not ($localAddrs | Where-Object {
        $ip = ConvertTo-StrictIp ($_ -replace '/(32|128)$', ''); -not ($ip -and (Test-InPrefixes $ip $TailnetPrefixes)) })

    # Is this rule's traffic over Tailscale stopped by the block rules? (They cover the ports and programs above.)
    $ports = @($pf.LocalPort | ForEach-Object { if ($_ -eq 'RPCEPMAP') { '135' } else { "$_" } })
    $byProgram = $RelatedPrograms -contains $leaf
    $byPort = $pf.Protocol -eq 'TCP' -and $ports.Count -gt 0 -and -not ($ports | Where-Object { $BlockTcpPorts -notcontains $_ })
    $tailnetCovered = $selfStrings.Count -gt 0 -and ($byProgram -or $byPort)

    $status = if ($allPorts -and $tailnetOnly) {
                  'SSH/RDP/SMB/printing ports covered by the block rules; every other port stays reachable from all tailnet devices (Tailscale''s design; use Tailscale ACLs to limit it)'
              } elseif ($allPorts) {
                  'NOT limited: allows every port from anywhere; review manually (never changed by this script)'
              } else {
                  $lan = if ($IncludeRelated) { if ($DryRun) { 'LAN: would be limited (-IncludeRelated)' } else { 'LAN: limited (-IncludeRelated)' } }
                         else { 'LAN: NOT limited (re-run with -IncludeRelated, or disable it if unused)' }
                  $ts  = if ($tailnetCovered) { 'tailnet: covered by the block rules' } else { 'tailnet: still reachable from all tailnet devices' }
                  "$lan; $ts"
              }

    if ($IncludeRelated -and -not $allPorts -and -not $DryRun) { Set-NetFirewallRule -Name $r.Name -RemoteAddress $tailscaleAndLan }
    [pscustomobject]@{ Rule = $r.DisplayName; Name = $r.Name; Reason = $reason; Status = $status }
}
$findings = @($findings)

Write-Host "`nAudit of related rules:"
if ($findings.Count -eq 0) { Write-Host '  none found' }
foreach ($f in $findings) {
    Write-Host ('  - {0} [{1}]' -f $f.Rule, $f.Name)
    Write-Host ('      why: {0}; status: {1}' -f $f.Reason, $f.Status)
}
