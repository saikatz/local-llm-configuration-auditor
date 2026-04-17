"""Asynchronous port scanner for detecting open LLM service ports."""

import asyncio
import logging
import socket

logger = logging.getLogger("llm_auditor")

# Max concurrent connection attempts (conservative for Windows)
MAX_CONCURRENT = 80
CONNECT_TIMEOUT = 1.5  # seconds


async def _check_port(sem: asyncio.Semaphore, host: str, port: int,
                       timeout: float) -> tuple[str, int] | None:
    """Attempt a TCP connection to host:port. Returns (host, port) if open, else None."""
    async with sem:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
            writer.close()
            await writer.wait_closed()
            logger.debug("OPEN  %s:%d", host, port)
            return (host, port)
        except (asyncio.TimeoutError, OSError, ConnectionRefusedError):
            return None


async def _scan_async(hosts: list[str], ports: list[int],
                      timeout: float = CONNECT_TIMEOUT,
                      progress_callback=None) -> list[tuple[str, int]]:
    """Scan all host/port combinations concurrently."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    tasks = []
    total = len(hosts) * len(ports)

    for host in hosts:
        for port in ports:
            tasks.append(_check_port(sem, host, port, timeout))

    results: list[tuple[str, int]] = []
    completed = 0

    for coro in asyncio.as_completed(tasks):
        result = await coro
        completed += 1
        if progress_callback and completed % max(1, total // 20) == 0:
            progress_callback(completed, total)
        if result is not None:
            results.append(result)

    # Final progress update
    if progress_callback:
        progress_callback(total, total)

    return results


def scan_targets(hosts: list[str], ports: list[int],
                 timeout: float = CONNECT_TIMEOUT,
                 progress_callback=None) -> list[tuple[str, int]]:
    """Synchronous wrapper — scan hosts for open ports.

    Args:
        hosts: List of IP addresses to scan.
        ports: List of TCP ports to check.
        timeout: Connection timeout in seconds.
        progress_callback: Optional callable(completed, total) for progress updates.

    Returns:
        List of (host, port) tuples where a connection succeeded.
    """
    logger.info("Scanning %d host(s) across %d port(s) ...", len(hosts), len(ports))
    logger.debug("Hosts: %s", hosts[:10])  # Log first 10 only
    logger.debug("Ports: %s", ports)

    try:
        results = asyncio.run(
            _scan_async(hosts, ports, timeout, progress_callback)
        )
    except OSError as exc:
        logger.error("Network error during scan: %s", exc)
        results = []

    logger.info("Scan complete. Found %d open port(s).", len(results))
    for host, port in sorted(results):
        logger.info("  Open: %s:%d", host, port)

    return sorted(results)
