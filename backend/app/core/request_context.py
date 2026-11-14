"""Trusted request metadata helpers.

Only trust X-Forwarded-For when the direct network peer is explicitly trusted.
For a single local Caddy proxy, use 127.0.0.1 and ::1 in the trusted list.
"""
import ipaddress

from fastapi import Request

from backend.app.core.config import TRUSTWALL_TRUSTED_PROXIES


def _trusted_networks():
    networks = []
    for value in TRUSTWALL_TRUSTED_PROXIES:
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return networks


def get_client_ip(request: Request) -> str:
    """Return the direct peer, or the last forwarded hop from a trusted proxy."""
    if request.client is None or not request.client.host:
        return "unknown"

    peer = request.client.host
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer

    if not any(peer_ip in network for network in _trusted_networks()):
        return str(peer_ip)

    forwarded = request.headers.get("x-forwarded-for", "")
    if not forwarded:
        return str(peer_ip)

    # Proxies append the address of the connecting client. The right-most
    # entry is the only forwarded value consumed for this single-proxy setup.
    candidate = forwarded.split(",")[-1].strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return str(peer_ip)
