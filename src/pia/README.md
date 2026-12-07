# Private Internet Access (PIA) VPN

This module handles PIA connections for the
[HOMESERVER Transmission service](../README.md). The launcher uses OpenVPN
and requires a forwarded peer port. The PIA integration also supports
WireGuard.

## Connection lifecycle

1. [`auth.py`](auth.py) authenticates with PIA and manages the session token.
2. [`regions.py`](regions.py) discovers eligible servers and measures latency.
   When port forwarding is requested, server selection filters for support.
3. [`openvpn.py`](openvpn.py) or [`wireguard.py`](wireguard.py) connects the VPN
   inside the configured network namespace.
4. [`portforward.py`](portforward.py) requests and binds a forwarded port when
   supported, then refreshes the binding while the connection is active.

[`api_client.py`](api_client.py) handles requests to PIA with certificate
verification and retry handling.

## Python interface

The integration module [`src.pia.integration`](integration.py) exposes:

- `pia_connect_vpn(credentials, **kwargs)` opens the connection. It accepts
  options such as `protocol` and `enable_port_forwarding` and returns the
  assigned port, or `None` if no port was assigned. Critical connection
  errors can terminate the caller.
- `pia_get_status()` reports the connection, protocol, server address, and
  forwarding state when available.
- `pia_cleanup_vpn()` stops the forwarding keepalive and requests VPN
  disconnection.
