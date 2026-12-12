# Secure Remote Access: Windows + OpenSSH + Tailscale

Hardened remote access to a Windows 11 PC from a MacBook. SSH is key-only and reachable **only** over a Tailscale private network, from a short list of trusted devices. VS Code Remote-SSH sits on top of it for development. Remote Desktop and file sharing (SMB) are limited to the same devices.

## Goals
- SSH: key-only (no passwords), reachable only from listed devices over Tailscale, never from the LAN or internet.
- RDP and SMB: reachable only from listed devices, over Tailscale or their home LAN address. These still use Windows password logins, so prefer the Tailscale path.
- Re-runnable scripts that validate before changing anything, keep backups, and never lock you out silently.
- Verify the result from logs, firewall state and connection state, not assumptions.

## Network diagram

```mermaid
flowchart LR
    subgraph Mac["MacBook (client)"]
        VSC["VS Code<br/>Remote-SSH"]
        KEY["ed25519 private key"]
    end
    subgraph TS["Tailscale tailnet (100.64.0.0/10)"]
        direction LR
        WG["WireGuard tunnel<br/>direct peer-to-peer"]
    end
    subgraph Win["Windows 11 PC (server)"]
        FW["Windows Firewall<br/>TCP 22 from listed devices'<br/>tailnet addresses only"]
        SSHD["OpenSSH sshd<br/>key-only, AllowUsers"]
        VSS[".vscode-server"]
    end
    Internet(("Internet / LAN")):::blocked
    Other(("Other tailnet devices")):::blocked
    VSC --> KEY --> WG --> FW --> SSHD --> VSS
    Internet -. "blocked: default 'Any' SSH rule disabled" .-> FW
    Other -. "blocked: tailnet block rules" .-> FW
    classDef blocked stroke-dasharray: 5 5,stroke:#c0392b,color:#c0392b;
```

## Authentication and session flow

```mermaid
sequenceDiagram
    participant M as MacBook (VS Code)
    participant T as Tailscale
    participant F as Windows Firewall
    participant S as sshd
    M->>T: Connect to PC's tailnet address
    T->>F: Packet arrives from the Mac's 100.x.x.x address
    F->>F: Source on the device allow-list? Allow TCP 22
    F->>S: Forward to sshd
    S->>M: Offer publickey auth only
    M->>S: Sign challenge with ed25519 key
    S->>S: Check administrators_authorized_keys, AllowUsers
    S-->>M: Accepted publickey
    M->>S: Install and start VS Code server over SSH
```

## Setup
1. Put your client's **public** key (for example `~/.ssh/id_ed25519.pub` from the Mac) in `scripts/authorized_key.local.pub`. This file is git-ignored. The script refuses to run without it, so it never installs a key that came with the repo.
2. Copy `scripts/devices.example.psd1` to `scripts/devices.local.psd1` (also git-ignored) and fill in your devices. See [ADDING-A-DEVICE.md](ADDING-A-DEVICE.md).
3. In an elevated PowerShell, **at the PC or over Remote Desktop** (not over SSH):
   ```powershell
   .\scripts\setup-sshd.ps1 -DryRun   # shows what would change
   .\scripts\setup-sshd.ps1
   ```

## What `setup-sshd.ps1` does
Safe to re-run. Each step reports what it did, and `-DryRun` shows the plan without changing anything.

1. **Checks first:** elevated shell, OpenSSH Server installed, a valid public key (the base64 blob is decoded and its key type checked, case-sensitively; private keys, option prefixes and multi-key files are rejected), and an `AllowUsers` account that is in the Administrators group (written in lowercase, as Windows OpenSSH expects).
2. **Refuses to run over SSH** when `sshd` would have to restart, because that can drop your session or lock you out. Pass `-AllowOverSsh` to override.
3. **Firewall before sshd:** disables the default "Any source" SSH rule and creates **SSH via Tailscale only** (TCP 22 from `100.64.0.0/10` and `fd7a:115c:a1e0::/48`) if it doesn't exist. An existing rule keeps its addresses, so re-running never widens access.
4. **Host keys:** on first install only, starts `sshd` once so Windows generates host keys. The firewall is already restricted at that point.
5. **Validates, then writes the config:** the new `sshd_config` is checked with `sshd -t` and only replaces the live one if it passes:

   | Setting | Value | Why |
   |---|---|---|
   | `AuthenticationMethods` | `publickey` | Keys only |
   | `PasswordAuthentication`, `KbdInteractiveAuthentication` | `no` | Closes brute-force paths |
   | `PermitEmptyPasswords` | `no` | Defense in depth |
   | `AllowUsers` | one account (`-User`, default: you) | Least privilege |
   | `MaxAuthTries` / `LoginGraceTime` | `3` / `30` | Limit guessing |

   The untouched Windows default is kept once as `backups/sshd_config.default`, and the current config is saved as `backups/sshd_config.<timestamp>.bak` before every change.
6. **Adds the key** to `administrators_authorized_keys` only if it's missing, including when it's already there with options such as `from="..."` (other keys are kept), then locks the file's ACL to SYSTEM and Administrators (by SID, so it works on any Windows language).
7. **Restarts `sshd` only when needed** (config changed, host keys just generated, or the service wasn't running). If it doesn't come back, the previous config is restored automatically and the script stops with an error.
8. **Applies the device allow-list** by running `allowed-devices.ps1` if `scripts/devices.local.psd1` exists.

## Restricting access to specific devices
`scripts/allowed-devices.ps1` limits the firewall to a short list of trusted devices:

| Service | Port | Allowed from |
|---|---|---|
| SSH | TCP 22 | Listed devices, over Tailscale only |
| Remote Desktop | TCP/UDP 3389 | Listed devices, over Tailscale or their LAN address |
| File sharing (SMB) | TCP 139, 445 | Listed devices, over Tailscale or their LAN address |

How it works:
- **Validates the list:** Tailscale entries must be single tailnet addresses, and LAN entries single private addresses. Ranges, `Any`, `LocalSubnet` and malformed values are rejected before anything changes.
- **Finds rules by port, not by name:** every enabled inbound allow rule for these ports is limited. This works on any Windows language and also catches copies of built-in rules, which are common (on the test PC the live SMB and spooler rules were GUID-named copies, not the built-ins).
- **Blocks the rest of the tailnet:** the Tailscale client installs `Tailscale-In` rules that allow **all** inbound traffic to the PC's Tailscale addresses, from any source, which would bypass the allow-list. The script adds block rules that mirror them: traffic **to** the PC's Tailscale addresses from anything except your devices and the PC itself, for TCP 22/135/139/445/3389, UDP 3389, RDP shadowing and the print spooler. Matching on the destination also covers traffic a tailnet subnet router or exit node delivers from non-tailnet addresses. Block rules override allow rules in Windows Firewall, and Tailscale doesn't manage them, so they survive Tailscale updates. Every other port stays reachable from the whole tailnet, which is Tailscale's design; Tailscale ACLs are the way to limit that.
- **Audits related rules:** it lists other rules that can still expose these services (RDP shadowing, print spooler RPC, same rule group, rules allowing every port) and reports, for each, whether LAN access is limited and whether tailnet access is covered by the block rules. `-IncludeRelated` limits their LAN access as well. Rules allowing every port, such as Tailscale's, are reported but never changed.
- **Won't cut off a session:** it refuses to apply a list that would cut off any open SSH session, including the one running it (`-Force` overrides). If it can't read a session's address, it stops rather than guess.

Why: a security review showed RDP and SMB were open to any address on the local network, and that `Tailscale-In` let every tailnet device reach every port.

- The device list is a private, git-ignored file, `scripts/devices.local.psd1`. Copy `scripts/devices.example.psd1` to create yours.
- To add or remove a device, edit that file and re-run the script (`-DryRun` first to preview). Full steps, including SSH keys, DHCP reservations, recovery and undo, are in [ADDING-A-DEVICE.md](ADDING-A-DEVICE.md).
- Limits: Windows Firewall accepts only IP addresses, so LAN access needs a DHCP reservation per device. A LAN address is not authentication, so prefer Tailscale when possible.

## Verification
- `sshd` service Running / Automatic.
- OpenSSH operational event log shows `Accepted publickey` from a listed device's tailnet address.
- `Get-NetTCPConnection -State Established -LocalPort 22` shows only listed devices.
- `tailscale status` shows the Mac as `direct` (not relayed).
- `.\scripts\allowed-devices.ps1 -DryRun` shows the expected addresses, and its audit lists nothing marked "NOT limited" that you care about.

Useful commands:
```powershell
Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 10 | Select TimeCreated, Message
.\scripts\allowed-devices.ps1 -DryRun -Verbose   # -Verbose also prints the tailnet block ranges
tailscale status
```

## Troubleshooting notes
**Symptom:** VS Code disconnected from a remote session after setup.
**Finding:** The session had moved from a VS Code tunnel (`code-tunnel`, server under `~\.vscode\cli`) to SSH (server under `~\.vscode-server`). Process start times, established connections and the `sshd` log showed the Mac connecting over SSH at the moment the old window dropped.
**Fix:** Stopped the unused tunnel processes and confirmed nothing restarts them at login (no scheduled task or Run key).

Other gotchas:
- `administrators_authorized_keys` must be readable only by SYSTEM and Administrators, or keys are silently ignored.
- Users in the Administrators group use `administrators_authorized_keys`, not `~\.ssh\authorized_keys`.
- `Get-NetTCPConnection -State Listen` may not show port 22 even when `sshd` logs that it is listening. Trust the event log, or test with `ssh user@tailnet-ip`.
- Windows `sshd -t` never exits on an invalid config when its output is captured through pipes. The setup script captures it through temp files instead, with a timeout.
- Windows Firewall allows traffic if **any** allow rule matches. Scoping one rule is not enough if another rule (such as `Tailscale-In`) also matches. Check with the audit.

## Possible next steps
- Tailscale ACLs as a second layer, so the tailnet itself limits which devices can reach these ports.
- Review stale devices in the Tailscale admin console and remove any you no longer use.
- Tailscale SSH or MFA on the tailnet identity provider.
- Alerting on failed `sshd` logins.
