"""Network utilities — local IP detection, subnet calculation, host enumeration."""

import logging
import socket
from ipaddress import IPv4Network, ip_address

logger = logging.getLogger("llm_auditor")


def get_local_ip() -> str:
    """Detect the machine's local (LAN) IP address."""
    try:
        # Connect to a public DNS to determine which local interface is used
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
        logger.debug("Detected local IP: %s", local_ip)
        return local_ip
    except OSError:
        logger.warning("Could not detect local IP; falling back to 127.0.0.1")
        return "127.0.0.1"


def get_subnet(ip: str, prefix: int = 24) -> str:
    """Derive a /prefix CIDR subnet from the given IP address."""
    network = IPv4Network(f"{ip}/{prefix}", strict=False)
    subnet = str(network)
    logger.debug("Derived subnet: %s", subnet)
    return subnet


def enumerate_hosts(cidr: str) -> list[str]:
    """Return a list of all usable host IPs in the given CIDR range."""
    try:
        network = IPv4Network(cidr, strict=False)
        hosts = [str(h) for h in network.hosts()]
        logger.debug("Enumerated %d hosts from %s", len(hosts), cidr)
        return hosts
    except ValueError as exc:
        logger.error("Invalid CIDR notation '%s': %s", cidr, exc)
        return []


def validate_target(target: str) -> tuple[bool, str]:
    """Validate a user-supplied target (single IP or CIDR range).

    Returns (is_valid, normalized_target_or_error_message).
    """
    target = target.strip()

    # CIDR notation
    if "/" in target:
        try:
            network = IPv4Network(target, strict=False)
            return True, str(network)
        except ValueError as exc:
            return False, f"Invalid CIDR range: {exc}"

    # Single IP
    try:
        ip_address(target)
        return True, target
    except ValueError:
        pass

    # Try resolving as hostname
    try:
        resolved = socket.gethostbyname(target)
        return True, resolved
    except socket.gaierror:
        return False, f"Cannot resolve '{target}' as an IP address or hostname."
