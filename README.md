# HOMESERVER vault scripts

The scripts under `/vault/scripts` manage NAS storage, start enabled portal
services, and run Transmission through a VPN on HOMESERVER.

- [`init.sh`](init.sh) checks that `/vault` is mounted, looks for the primary
  and backup NAS drives, and starts the enabled portal services listed in the
  appliance configuration.
- [`mountDrive.sh`](mountDrive.sh), [`unmountDrive.sh`](unmountDrive.sh), and
  [`closeNAS.sh`](closeNAS.sh) handle mounting and releasing NAS volumes,
  including opening and closing LUKS mappings for encrypted drives.
- [`transmission.py`](transmission.py) runs the Transmission daemon in a
  dedicated network namespace using Private Internet Access (PIA). See
  [Transmission and VPN on HOMESERVER](src/README.md) for its runtime behavior.
