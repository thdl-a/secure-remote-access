# Secure Remote Access: Windows + OpenSSH + Tailscale

Hardened remote access to a Windows 11 PC from a MacBook. SSH is key-only and reachable **only** over a Tailscale private network, and VS Code Remote-SSH sits on top of it for development.

## Goals
- No password logins, no exposure to the LAN or internet.
- Re-runnable setup script with a config backup for rollback.
- Verify the result from logs and connection state, not assumptions.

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
        FW["Windows Firewall<br/>TCP 22 from Tailscale ranges only"]
        SSHD["OpenSSH sshd<br/>key-only, AllowUsers"]
        VSS[".vscode-server"]
    end
    Internet(("Internet / LAN")):::blocked
    VSC --> KEY --> WG --> FW --> SSHD --> VSS
    Internet -. "blocked: default 'Any' SSH rule disabled" .-> FW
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
    T->>F: Packet arrives from 100.x.x.x
    F->>F: Source in Tailscale range? Allow TCP 22
    F->>S: Forward to sshd
    S->>M: Offer publickey auth only
    M->>S: Sign challenge with ed25519 key
    S->>S: Check administrators_authorized_keys, AllowUsers
    S-->>M: Accepted publickey
    M->>S: Install and start VS Code server over SSH
```

## What the script does
`scripts/setup-sshd.ps1` (run in elevated PowerShell, safe to re-run):

1. Starts `sshd` once so Windows generates host keys and the default config, then stops it.
2. Backs up the default `sshd_config`.
3. Writes a hardened config:

   | Setting | Value | Why |
   |---|---|---|
   | `AuthenticationMethods` | `publickey` | Keys only |
   | `PasswordAuthentication`, `KbdInteractiveAuthentication` | `no` | Closes brute-force paths |
   | `PermitEmptyPasswords` | `no` | Defense in depth |
   | `AllowUsers` | one account | Least privilege |
   | `MaxAuthTries` / `LoginGraceTime` | `3` / `30` | Limit guessing |

4. Installs the public key into `administrators_authorized_keys` and locks its ACL with `icacls` (Windows sshd rejects loose permissions).
5. Disables the default "Any source" SSH firewall rule and adds **SSH via Tailscale only**: TCP 22 from `100.64.0.0/10` and `fd7a:115c:a1e0::/48`, all profiles.
6. Validates with `sshd -t`, then enables and starts the service.

Before running, replace the `$pub` value in the script with your own public key. `AllowUsers` is set to the account running the script (`$sshUser = $env:USERNAME`); change that line if a different account should log in.

## Restricting access to specific devices
Reaching the tailnet is not enough on its own. `scripts/allowed-devices.ps1` narrows the firewall further so only a short list of trusted devices can connect:

| Service | Port | Allowed from |
|---|---|---|
| SSH | 22 | Listed devices, over Tailscale only |
| Remote Desktop | 3389 | Listed devices, over Tailscale or their LAN address |
| File sharing (SMB) | 445 | Listed devices, over Tailscale or their LAN address |

Why: a security review showed RDP and SMB were open to any address on the local network (the built-in rules default to "Any"). Scoping them to specific device addresses removes that exposure. SSH is narrowed from "any tailnet device" to the listed devices.

- The device list is a private file, `scripts/devices.local.psd1`, which is git-ignored. Copy `scripts/devices.example.psd1` to create yours.
- To add or remove a device, edit that file and re-run the script. Full steps, including SSH keys, DHCP reservations, recovery and undo, are in [ADDING-A-DEVICE.md](ADDING-A-DEVICE.md).
- Limits: Windows Firewall accepts only IP addresses, so LAN access needs a DHCP reservation per device. A LAN address is not authentication, so prefer Tailscale when possible.

## Verification
- `sshd` service Running / Automatic.
- OpenSSH operational event log shows `Accepted publickey` from the Mac's tailnet address.
- `Get-NetTCPConnection -State Established -LocalPort 22` shows only tailnet peers.
- `tailscale status` shows the Mac as `direct` (not relayed).
- Firewall: only the Tailscale-scoped rule is enabled.

Useful commands:
```powershell
Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 10 | Select TimeCreated, Message
Get-NetFirewallRule -DisplayName '*SSH*' | Select DisplayName, Enabled, Action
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

## Possible next steps
- Tailscale ACLs as a second layer, so the tailnet itself limits which devices can reach port 22.
- Review stale devices in the Tailscale admin console and remove any you no longer use.
- Tailscale SSH or MFA on the tailnet identity provider.
- Alerting on failed `sshd` logins.
