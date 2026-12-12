# Example device list. Copy to devices.local.psd1 (which git ignores) and use your own addresses.
# Find Tailscale addresses in the Tailscale admin console or with: tailscale status --json
# Leave Lan as @() for a device that should only connect over Tailscale.
@{
    Devices = @(
        @{
            Name      = 'my-laptop'
            Tailscale = @('100.64.0.10', 'fd7a:115c:a1e0::10')
            Lan       = @('192.168.1.20')
        }
        @{
            Name      = 'my-phone'
            Tailscale = @('100.64.0.11', 'fd7a:115c:a1e0::11')
            Lan       = @()
        }
    )
}
