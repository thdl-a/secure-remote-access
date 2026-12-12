# Adding or removing a trusted device

No AI needed. Everything below runs on the Windows PC in an **elevated PowerShell** (right-click, Run as administrator), except where it says otherwise. Examples use placeholder addresses (`100.64.0.x`, `192.168.1.x`); use your own.

## What is protected

| Service | Port | Who can connect |
|---|---|---|
| SSH | 22 | Listed devices, over Tailscale only |
| Remote Desktop | 3389 | Listed devices, over Tailscale or their home LAN address |
| File sharing (SMB) | 139, 445 | Listed devices, over Tailscale or their home LAN address |

Everyone else is blocked from these services by the firewall: other devices on your home network, and other devices on your tailnet (by the "Block non-listed tailnet devices" rules, which also cover RDP shadowing and the print spooler). SSH also needs the right key, and RDP and SMB need your Windows password. Other ports on this PC stay reachable from your whole tailnet; that's how Tailscale works, and Tailscale ACLs are the way to limit it.

The device list lives in one private file, `scripts/devices.local.psd1`. It is git-ignored so your real addresses never reach GitHub. `scripts/devices.example.psd1` shows the format. On a fresh clone, copy the example to `devices.local.psd1` and fill it in.

## Add a device

### 1. Get the device's addresses
- **Tailscale addresses:** in the Tailscale admin console (Machines page), or on this PC run `tailscale status --json` and find the device. You want both its `100.x.x.x` address and its `fd7a:...` address.
- **Home LAN address (optional, only if you want RDP/SMB without Tailscale):** on the device, look in its Wi-Fi settings for its IP address (for example `192.168.1.xx`).
- **Give it a fixed LAN address:** in your router's admin page, add a DHCP reservation for the device so its LAN address never changes. If you skip this, the LAN address in the firewall will go stale and LAN access will stop working. (Phones and Macs often use a different "private" MAC address per Wi-Fi network. Use the MAC the device shows for your home network.)

### 2. Add the device to the list
Open `scripts/devices.local.psd1` and copy one of the existing blocks inside `Devices`:

```powershell
@{
    Name      = 'my-new-device'
    Tailscale = @('100.64.0.12', 'fd7a:115c:a1e0::12')
    Lan       = @('192.168.1.22')    # use @() if you don't want LAN access
}
```

Only single addresses are accepted. Ranges, `Any` and similar values are rejected so a typo can't open things up.

### 3. Preview, then apply
```powershell
.\scripts\allowed-devices.ps1 -DryRun   # shows exactly what would change, changes nothing
.\scripts\allowed-devices.ps1
```
It prints the allowed addresses for every SSH, RDP and SMB rule, updates the tailnet block rules, and ends with an audit of related rules. Check that your new addresses are in there.

It refuses to apply a list that would cut off any open SSH session, including your own, so you can't lock yourself out by accident.

### 4. Let it log in over SSH (only if the device needs SSH)
1. On the new device, make a key: `ssh-keygen -t ed25519`. Copy the `.pub` file it creates to this PC (it's a public key, so it's safe to copy around).
2. Add it with the setup script. It adds the key only if it's missing, keeps all existing keys, and fixes the file's permissions:
   ```powershell
   .\scripts\setup-sshd.ps1 -PublicKeyPath C:\path\to\new-device.pub
   ```
   Or add the line by hand to the end of `C:\ProgramData\ssh\administrators_authorized_keys`, then check the file is still locked down: `icacls C:\ProgramData\ssh\administrators_authorized_keys` should list only `Administrators` and `SYSTEM`. If anyone else is listed, fix it with:
   ```powershell
   icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F"
   ```

### 5. Test from the new device
- SSH: `ssh <your-user>@<this-pc's-tailscale-address>`.
- RDP: connect to this PC's Tailscale address.
- If it fails, see "If something stops working" below.

## Remove a device
1. Delete its block from `scripts/devices.local.psd1` and run `.\scripts\allowed-devices.ps1` again.
2. Delete its line from `C:\ProgramData\ssh\administrators_authorized_keys`.
3. If the device is lost or sold, also remove it in the Tailscale admin console (Machines, then the `...` menu, then Remove), and delete its DHCP reservation on the router.

## Check the current state at any time
```powershell
.\scripts\allowed-devices.ps1 -DryRun            # current plan plus the audit, changes nothing
.\scripts\allowed-devices.ps1 -DryRun -Verbose   # also lists the blocked tailnet ranges
```

## If something stops working
- **Can't connect over the LAN:** the device's LAN address probably changed. Find its new address, update `Lan` in `devices.local.psd1`, and re-run the script. Then set a DHCP reservation so it stops changing.
- **Can't connect over Tailscale:** check `tailscale status` on both ends. The device should show as active, not offline. Then check its Tailscale addresses in the list match what `tailscale status --json` shows.
- **Locked out of everything remotely:** sit at this PC (or use Remote Desktop over the LAN if that still works), then open SSH back up to your whole tailnet for a moment, fix the list and re-run the script:
  ```powershell
  Get-NetFirewallRule -Name 'SRA-Block-*' | Disable-NetFirewallRule
  Set-NetFirewallRule -DisplayName 'SSH via Tailscale only' -RemoteAddress 100.64.0.0/10,fd7a:115c:a1e0::/48
  ```
  Re-running `allowed-devices.ps1` re-enables the block rules.
- **sshd won't start after running setup-sshd.ps1:** the script restores the previous config automatically and says so. Read the error in `Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 20`. To roll back by hand, copy the newest `backups\sshd_config.*.bak` over `C:\ProgramData\ssh\sshd_config` and run `Start-Service sshd`.
- **Undo everything and go back to wide-open RDP/SMB:**
  ```powershell
  Get-NetFirewallRule -Name 'SRA-Block-*' | Remove-NetFirewallRule
  Set-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP','RemoteDesktop-UserMode-In-UDP' -RemoteAddress Any
  ```
  For SMB, find the live rule(s) with `.\scripts\allowed-devices.ps1 -DryRun` (the name is in square brackets) and run `Set-NetFirewallRule -Name '<that name>' -RemoteAddress Any`.

## Limits to know about
- A LAN address in a firewall rule is not real authentication. Someone on your home network could set their device to that address and reach the RDP/SMB login. They would still need your password. Tailscale addresses can't be faked this way, so connect over Tailscale when you can.
- Windows Updates can occasionally reset built-in firewall rules, and reinstalling Tailscale recreates its own rules. If something seems open again, re-run `scripts/allowed-devices.ps1` and read its audit.
