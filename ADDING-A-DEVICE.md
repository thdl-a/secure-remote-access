# Adding or removing a trusted device

No AI needed. Everything below runs on the Windows PC in an **elevated PowerShell** (right-click, Run as administrator), except where it says otherwise. Examples use placeholder addresses (`100.64.0.x`, `192.168.1.x`); use your own.

## What is protected

| Service | Port | Who can connect |
|---|---|---|
| SSH | 22 | Listed devices, over Tailscale only |
| Remote Desktop | 3389 | Listed devices, over Tailscale or their home LAN address |
| File sharing (SMB) | 445 | Listed devices, over Tailscale or their home LAN address |

Everyone else, including other devices on your tailnet and on your home network, is blocked by the firewall. SSH also needs the right key, and RDP and SMB need your Windows password.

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

### 3. Apply it
```powershell
.\scripts\allowed-devices.ps1
```
It prints the final list of allowed addresses for each rule. Check that your new addresses are in there.

### 4. Let it log in over SSH (only if the device needs SSH)
1. On the new device, make a key: `ssh-keygen -t ed25519`. Copy the contents of the `.pub` file it creates.
2. On this PC, add that one line to the end of `C:\ProgramData\ssh\administrators_authorized_keys`.
3. Check the file is still locked down: `icacls C:\ProgramData\ssh\administrators_authorized_keys` should list only `Administrators` and `SYSTEM`. If anyone else is listed, fix it with:
   ```powershell
   icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant "BUILTIN\Administrators:F" /grant "NT AUTHORITY\SYSTEM:F"
   ```

### 5. Test from the new device
- SSH: `ssh <your-user>@<this-pc's-tailscale-address>`.
- RDP: connect to this PC's Tailscale address.
- If it fails, see "If something stops working" below.

## Remove a device
1. Delete its block from `scripts/devices.local.psd1` and run the script again.
2. Delete its line from `C:\ProgramData\ssh\administrators_authorized_keys`.
3. If the device is lost or sold, also remove it in the Tailscale admin console (Machines, then the `...` menu, then Remove), and delete its DHCP reservation on the router.

## Check the current state at any time
```powershell
Get-NetFirewallRule -DisplayName 'SSH via Tailscale only','Remote Desktop - User Mode (TCP-In)','Remote Desktop - User Mode (UDP-In)','File and Printer Sharing (Restrictive) (SMB-In)' |
  ForEach-Object { "$($_.DisplayName) -> " + ((Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $_).RemoteAddress -join ', ') }
```

## If something stops working
- **Can't connect over the LAN:** the device's LAN address probably changed. Find its new address, update `Lan` in `devices.local.psd1`, and re-run the script. Then set a DHCP reservation so it stops changing.
- **Can't connect over Tailscale:** check `tailscale status` on both ends. The device should show as active, not offline.
- **Locked out of everything remotely:** sit at this PC and re-open the SSH rule to your whole tailnet for a moment, then fix the list and re-run the script:
  ```powershell
  Set-NetFirewallRule -DisplayName 'SSH via Tailscale only' -RemoteAddress 100.64.0.0/10,fd7a:115c:a1e0::/48
  ```
- **Undo everything and go back to the old wide-open RDP/SMB rules:**
  ```powershell
  Set-NetFirewallRule -DisplayName 'Remote Desktop - User Mode (TCP-In)' -RemoteAddress Any
  Set-NetFirewallRule -DisplayName 'Remote Desktop - User Mode (UDP-In)' -RemoteAddress Any
  Set-NetFirewallRule -DisplayName 'File and Printer Sharing (Restrictive) (SMB-In)' -RemoteAddress Any
  ```

## Limits to know about
- A LAN address in a firewall rule is not real authentication. Someone on your home network could set their device to that address and reach the RDP/SMB login. They would still need your password. Tailscale addresses can't be faked this way, so connect over Tailscale when you can.
- Windows Updates can occasionally reset built-in firewall rules. If RDP or SMB seem open to everyone again, re-run `scripts/allowed-devices.ps1`.
