![Vault — Encrypted NAS storage and VPN-isolated services](assets/hero.png)

# Vault

**Encrypted NAS storage and VPN-isolated services for your HomeServer.** Vault holds the `/vault/scripts` utilities that unlock and mount LUKS-encrypted NAS drives, bring up your enabled portal services, and confine Transmission inside its own dedicated VPN network namespace.

## Why Vault exists

Plug an unencrypted USB drive into a home box and anyone who walks off with the disk has your files. Run a torrent daemon on the main network interface and one dropped VPN tunnel leaks your home IP.

Vault keeps both boundaries explicit. Drives stay LUKS-encrypted at rest and are cleanly unmounted and closed on shutdown. Transmission runs inside its own isolated Linux network namespace backed by Private Internet Access (PIA), separated from the rest of your house traffic.

## How it works

![How Vault manages your drives: Unlock, Mount, Isolate, Close](assets/how-it-works.png)

1. **Unlock** — Open LUKS-encrypted storage volumes cleanly.
2. **Mount** — Attach primary and backup NAS drives and verify `/vault` is mounted before starting portal services.
3. **Isolate** — Launch the Transmission daemon inside a dedicated VPN network namespace.
4. **Close** — Unmount NAS volumes and close LUKS mappings cleanly on shutdown or drive release.

## Key scripts

- [`init.sh`](init.sh) — Confirms `/vault` is mounted, locates the primary and backup NAS drives, and starts the enabled portal services declared in the appliance configuration.
- [`mountDrive.sh`](mountDrive.sh), [`unmountDrive.sh`](unmountDrive.sh), and [`closeNAS.sh`](closeNAS.sh) — Mount, unmount, and release NAS volumes, including opening and closing LUKS mappings for encrypted drives.
- [`transmission.py`](transmission.py) — Runs Transmission inside an isolated VPN network namespace using Private Internet Access (PIA). See [Transmission and VPN on HOMESERVER](src/README.md) for runtime details.

## Part of the Sovereign 3

Vault is part of the **Sovereign 3** appliance suite from **HOMESERVER LLC**:

- **[Coronatio](https://github.com/HOMESERVERSLTD/coronatio)** — The Rust front-door portal for your house
- **[Harmonia](https://github.com/HOMESERVERSLTD/harmonia)** — Self-healing updates for appliances you own
- **[Caduceus](https://github.com/HOMESERVERSLTD/caduceus)** — One verified control plane across web, CLI, and desktop
- **[Keyman](https://github.com/HOMESERVERSLTD/keyman)** — Local-only credential vault with zero cloud accounts
- **[Noesis](https://github.com/HOMESERVERSLTD/noesis)** — Private AI workbench running on your own hardware
- **[Rebis](https://github.com/HOMESERVERSLTD/rebis)** — Fail-closed network posture for appliances on the road
- **[Linker](https://github.com/HOMESERVERSLTD/linker)** — Terminal hardlink manager for your NAS library

Learn more at **[arpaservers.com](https://arpaservers.com)**.

## License

Vault is licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for the full terms.
