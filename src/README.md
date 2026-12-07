# Transmission and VPN on HOMESERVER

[`transmission.py`](../transmission.py) runs the Transmission daemon inside
an isolated Linux network namespace named `vpn`. Normal startup needs both
PIA and Transmission owner keys. If a key is missing, the script reports
`transmission-awaiting-owner-key` and exits before configuring the network.

## Running the service

1. [`vpn.py`](vpn.py) prepares the namespace, connects it to the host with a
   virtual Ethernet pair, and manages routing and nftables rules.
2. The [PIA integration](pia/README.md) connects over OpenVPN for this service
   and requests a forwarded peer port. Transmission startup requires that port.
3. [`templateEngine.py`](templateEngine.py) generates the runtime settings,
   including RPC authentication and the forwarded peer port. The launcher
   starts the daemon using the namespace's configuration directory,
   `/etc/netns/vpn/transmission-daemon`.

While running, the launcher checks for the namespace, the daemon process,
and the forwarded-port file. It attempts recovery if one is missing.

## Stopping the service

`transmission.py --stop` requests cleanup and does not require owner keys.
If the namespace is present, [`teardown.py`](teardown.py) stops its processes
and removes the associated firewall rules, interfaces, and runtime files.
If no namespace is present, `--stop` exits without teardown.
