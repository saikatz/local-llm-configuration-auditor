"""Interactive CLI — handles user input, orchestrates scan workflow, displays results."""

import logging
import os
import sys
import time
import webbrowser

from .auditor import audit_all
from .local_detector import run_local_detection
from .network import enumerate_hosts, get_local_ip, get_subnet, validate_target
from .platforms import get_all_ports, get_extended_ports
from .report import generate_report
from .scanner import scan_targets

logger = logging.getLogger("llm_auditor")


# ---------------------------------------------------------------------------
# Windows console color support
# ---------------------------------------------------------------------------

def _enable_colors() -> bool:
    """Enable ANSI escape codes on Windows 10+. Returns True if colors work."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        # STD_OUTPUT_HANDLE = -11
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        kernel32.GetConsoleMode(handle, ctypes.byref(mode))
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        return True
    except Exception:
        return False


USE_COLOR = _enable_colors()


class _C:
    """ANSI color codes — gracefully degrades to empty strings."""
    RESET   = "\033[0m"   if USE_COLOR else ""
    BOLD    = "\033[1m"   if USE_COLOR else ""
    DIM     = "\033[2m"   if USE_COLOR else ""
    CYAN    = "\033[96m"  if USE_COLOR else ""
    GREEN   = "\033[92m"  if USE_COLOR else ""
    YELLOW  = "\033[93m"  if USE_COLOR else ""
    RED     = "\033[91m"  if USE_COLOR else ""
    MAGENTA = "\033[95m"  if USE_COLOR else ""
    BLUE    = "\033[94m"  if USE_COLOR else ""
    WHITE   = "\033[97m"  if USE_COLOR else ""


BANNER = rf"""
{_C.CYAN}  _     _     __  __    _             _ _ _
 | |   | |   |  \/  |  / \  _   _  __| (_) |_ ___  _ __
 | |   | |   | |\/| | / _ \| | | |/ _` | | __/ _ \| '__|
 | |___| |___| |  | |/ ___ \ |_| | (_| | | || (_) | |
 |_____|_____|_|  |_/_/   \_\__,_|\__,_|_|\__\___/|_|{_C.RESET}

  {_C.BOLD}Local LLM Configuration Auditor{_C.RESET}
  {_C.DIM}Scan your network for exposed AI model endpoints
  and check their security configuration.{_C.RESET}
"""

DISCLAIMER = (
    f"  {_C.YELLOW}[!] AUTHORIZED USE ONLY{_C.RESET} -- Only scan networks you own or\n"
    f"      have explicit written permission to test.\n"
)

SEPARATOR = f"  {_C.DIM}{'=' * 54}{_C.RESET}"
THIN_SEP  = f"  {_C.DIM}{'-' * 54}{_C.RESET}"


def _print(msg: str = "") -> None:
    """Print and also log at DEBUG level."""
    print(msg)
    if msg.strip():
        # Strip ANSI codes for the log file
        import re
        clean = re.sub(r"\033\[[0-9;]*m", "", msg)
        logger.debug("[CLI] %s", clean.strip())


def _step(number: int, total: int, text: str) -> None:
    """Print a numbered step indicator."""
    _print(f"\n  {_C.CYAN}[Step {number}/{total}]{_C.RESET} {_C.BOLD}{text}{_C.RESET}")
    _print(THIN_SEP)


def _check_dependencies() -> None:
    """Check that required packages are installed and print status."""
    _print()
    _print(f"  {_C.DIM}Checking dependencies ...{_C.RESET}")
    issues = []

    try:
        import requests  # noqa: F401
    except ImportError:
        issues.append("requests")

    try:
        import psutil  # noqa: F401
        _print(f"    {_C.GREEN}*{_C.RESET} psutil      - installed (full local detection)")
    except ImportError:
        _print(f"    {_C.YELLOW}*{_C.RESET} psutil      - {_C.YELLOW}not installed{_C.RESET} (limited local detection)")
        _print(f"                    {_C.DIM}Install with: pip install psutil{_C.RESET}")

    if issues:
        _print(f"\n  {_C.RED}Missing required packages: {', '.join(issues)}{_C.RESET}")
        _print(f"  Run: pip install -r requirements.txt")
        sys.exit(1)

    _print()


def _prompt_scan_mode() -> tuple[str, list[str]]:
    """Prompt the user to choose a scan mode. Returns (description, host_list)."""
    _print()
    _print(f"  {_C.BOLD}What would you like to scan?{_C.RESET}")
    _print()
    _print(f"    {_C.CYAN}[1]{_C.RESET} This machine     {_C.DIM}-- deep-scan localhost for all LLM platforms{_C.RESET}")
    _print(f"    {_C.CYAN}[2]{_C.RESET} Full subnet      {_C.DIM}-- scan your local /24 network{_C.RESET}")
    _print(f"    {_C.CYAN}[3]{_C.RESET} Custom target    {_C.DIM}-- enter an IP or CIDR range{_C.RESET}")
    _print(f"    {_C.CYAN}[q]{_C.RESET} Quit")
    _print()

    while True:
        try:
            choice = input(f"  {_C.CYAN}>{_C.RESET} Enter choice (1/2/3/q): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            raise KeyboardInterrupt

        if choice in ("1", ""):
            return "localhost (127.0.0.1)", ["127.0.0.1"]

        elif choice == "2":
            local_ip = get_local_ip()
            if local_ip == "127.0.0.1":
                _print(f"  {_C.YELLOW}Could not detect a LAN IP. Falling back to localhost.{_C.RESET}")
                return "localhost (127.0.0.1)", ["127.0.0.1"]
            subnet = get_subnet(local_ip)
            hosts = enumerate_hosts(subnet)
            _print(f"  {_C.GREEN}Detected local IP:{_C.RESET} {local_ip}")
            _print(f"  {_C.GREEN}Scanning subnet:{_C.RESET}   {subnet} ({len(hosts)} hosts)")
            return subnet, hosts

        elif choice == "3":
            return _prompt_custom_target()

        elif choice == "q":
            _print(f"\n  {_C.DIM}Goodbye!{_C.RESET}\n")
            sys.exit(0)

        else:
            _print(f"  {_C.YELLOW}Invalid choice.{_C.RESET} Please enter 1, 2, 3, or q.")


def _prompt_custom_target() -> tuple[str, list[str]]:
    """Prompt for a custom IP or CIDR range."""
    _print(f"\n  {_C.DIM}Examples: 192.168.1.50  or  192.168.1.0/24  or  10.0.0.0/16{_C.RESET}")
    while True:
        try:
            target = input(f"  {_C.CYAN}>{_C.RESET} Enter target: ").strip()
        except (EOFError, KeyboardInterrupt):
            raise KeyboardInterrupt

        if not target:
            _print(f"  {_C.YELLOW}Please enter a valid target.{_C.RESET}")
            continue

        valid, normalized = validate_target(target)
        if not valid:
            _print(f"  {_C.RED}Error:{_C.RESET} {normalized}")
            continue

        # Single IP or CIDR
        if "/" in normalized:
            hosts = enumerate_hosts(normalized)
            if not hosts:
                _print(f"  {_C.YELLOW}No hosts in that range.{_C.RESET}")
                continue
            _print(f"  Scanning range: {_C.GREEN}{normalized}{_C.RESET} ({len(hosts)} hosts)")
            return normalized, hosts
        else:
            _print(f"  Scanning host: {_C.GREEN}{normalized}{_C.RESET}")
            return normalized, [normalized]


def _progress_callback(completed: int, total: int) -> None:
    """Print scan progress with colored bar."""
    pct = int(completed / total * 100) if total else 100
    bar_len = 30
    filled = int(bar_len * completed / total) if total else bar_len
    bar = f"{_C.GREEN}{'#' * filled}{_C.DIM}{'.' * (bar_len - filled)}{_C.RESET}"
    print(f"\r  Scanning: [{bar}] {pct:3d}% ({completed}/{total})", end="", flush=True)
    if completed == total:
        print()  # newline at end


def _display_local_detection(local_result: dict) -> None:
    """Display local detection findings in the terminal."""
    findings = local_result["findings"]
    summary = local_result["summary"]
    dormant = local_result["dormant"]

    _print()
    _print(SEPARATOR)
    _print(f"  {_C.BOLD}LOCAL MACHINE DEEP-SCAN RESULTS{_C.RESET}")
    _print(SEPARATOR)

    if not summary["psutil_available"]:
        _print(f"  {_C.YELLOW}[!] psutil not installed{_C.RESET} -- process/port detection limited")
        _print(f"      Install with: pip install psutil")
        _print()

    if not findings:
        _print()
        _print(f"  {_C.GREEN}No LLM platforms detected on this machine.{_C.RESET}")
        _print()
        return

    _print(f"\n  Detections: {_C.BOLD}{summary['total']}{_C.RESET} total")
    _print(f"    {_C.GREEN}Running:{_C.RESET}    {summary['running']}")
    _print(f"    {_C.DIM}Dormant:{_C.RESET}    {summary['dormant']}")
    _print(f"    {_C.YELLOW}Configured:{_C.RESET} {summary['configured']}")
    _print(f"    {_C.MAGENTA}Container:{_C.RESET}  {summary['container']}")
    _print()

    # Group by status
    status_styles = [
        ("RUNNING",                          "running",    _C.GREEN),
        ("CONTAINER",                        "container",  _C.MAGENTA),
        ("CONFIGURED (env vars)",            "configured", _C.YELLOW),
        ("DORMANT (installed but not running)", "dormant", _C.DIM),
    ]
    for status_label, status_key, color in status_styles:
        group = [f for f in findings if f["status"] == status_key]
        if not group:
            continue
        _print(f"  {color}[{status_label}]{_C.RESET}")
        for f in group:
            port_str = f":{f['port']}" if f.get("port") else ""
            _print(f"    {color}*{_C.RESET} {_C.BOLD}{f['platform']}{port_str}{_C.RESET}"
                   f" {_C.DIM}({f['method']}){_C.RESET} -- {f['detail']}")
        _print()

    if dormant:
        _print(f"  {_C.DIM}[*] Dormant platforms are installed but not currently")
        _print(f"      running a server. They may still contain model files")
        _print(f"      and configuration that should be reviewed.{_C.RESET}")
        _print()


def _display_summary(audit_results: list[dict]) -> None:
    """Display a terminal summary of audit findings."""
    _print()
    _print(SEPARATOR)
    _print(f"  {_C.BOLD}SECURITY AUDIT RESULTS{_C.RESET}")
    _print(SEPARATOR)

    if not audit_results:
        _print()
        _print(f"  {_C.GREEN}No exposed LLM services were detected.{_C.RESET}")
        _print(f"  {_C.DIM}Your scanned targets appear clean.{_C.RESET}")
        _print()
        return

    total_findings = sum(len(r["findings"]) for r in audit_results)
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in audit_results:
        for f in r["findings"]:
            if f["severity"] in sev_counts:
                sev_counts[f["severity"]] += 1

    _print(f"\n  Services found: {_C.BOLD}{len(audit_results)}{_C.RESET}")
    _print(f"  Total findings: {_C.BOLD}{total_findings}{_C.RESET}")

    # Severity bar
    if total_findings:
        parts = []
        if sev_counts["CRITICAL"]:
            parts.append(f"{_C.RED}CRITICAL:{sev_counts['CRITICAL']}{_C.RESET}")
        if sev_counts["HIGH"]:
            parts.append(f"{_C.YELLOW}HIGH:{sev_counts['HIGH']}{_C.RESET}")
        if sev_counts["MEDIUM"]:
            parts.append(f"{_C.BLUE}MEDIUM:{sev_counts['MEDIUM']}{_C.RESET}")
        if sev_counts["LOW"]:
            parts.append(f"{_C.DIM}LOW:{sev_counts['LOW']}{_C.RESET}")
        _print(f"  Breakdown:      {' | '.join(parts)}")
    _print()

    sev_color = {
        "CRITICAL": _C.RED,
        "HIGH": _C.YELLOW,
        "MEDIUM": _C.BLUE,
        "LOW": _C.DIM,
    }

    for result in audit_results:
        host = result["host"]
        port = result["port"]
        platform = result["platform"]
        findings = result["findings"]

        _print(f"  {_C.CYAN}+--{_C.RESET} {_C.BOLD}{platform}{_C.RESET} @ {host}:{port}")
        if not findings:
            _print(f"  {_C.CYAN}|{_C.RESET}   {_C.GREEN}[OK] No issues detected{_C.RESET}")
        else:
            for f in findings:
                sev = f["severity"]
                col = sev_color.get(sev, "")
                _print(f"  {_C.CYAN}|{_C.RESET}   {col}[{sev:8s}]{_C.RESET} {f['title']}")
        _print(f"  {_C.CYAN}+{'-' * 52}{_C.RESET}")
        _print()


def _prompt_open_report(report_path: str) -> None:
    """Ask the user if they want to open the HTML report in their browser."""
    try:
        choice = input(f"\n  {_C.CYAN}>{_C.RESET} Open report in browser? (Y/n): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    if choice in ("y", "yes", ""):
        webbrowser.open(report_path)
        _print(f"  {_C.DIM}Opening report ...{_C.RESET}")


def main() -> None:
    """Main CLI entrypoint."""
    _print(BANNER)
    _print(DISCLAIMER)
    _print(SEPARATOR)

    # Dependency check
    _check_dependencies()

    # Step 1: Choose scan mode
    total_steps_base = 3  # port scan, audit, report
    scan_target, hosts = _prompt_scan_mode()
    _print()

    start_time = time.time()
    is_localhost = (hosts == ["127.0.0.1"])
    local_result = None
    extra_ports_from_local: set[tuple[str, int]] = set()
    step = 1
    total_steps = total_steps_base + (1 if is_localhost else 0)

    # Step: For localhost scans, run deep local detection first
    if is_localhost:
        _step(step, total_steps, "Deep-scanning local machine")
        _print(f"  {_C.DIM}Checking processes, config files, environment vars,")
        _print(f"  Docker containers, and listening ports ...{_C.RESET}")
        _print()
        local_result = run_local_detection()
        _display_local_detection(local_result)

        # Merge any active ports discovered by local detection
        for host, port in local_result["active_ports"]:
            extra_ports_from_local.add(("127.0.0.1", port))

        step += 1

    # Step: Port scan
    if is_localhost:
        ports = get_extended_ports()
    else:
        ports = get_all_ports()

    _step(step, total_steps, "Scanning ports")
    _print(f"  Hosts: {_C.BOLD}{len(hosts)}{_C.RESET}  |  "
           f"Ports: {_C.BOLD}{len(ports)}{_C.RESET}  "
           f"{_C.DIM}({', '.join(map(str, ports))}){_C.RESET}")
    _print()

    open_ports = scan_targets(hosts, ports, progress_callback=_progress_callback)
    scan_elapsed = time.time() - start_time

    # Merge local-detected active ports into the scan results
    open_port_set = set(open_ports)
    open_port_set.update(extra_ports_from_local)
    open_ports = sorted(open_port_set)
    step += 1

    if not open_ports:
        _print()
        _print(f"  {_C.GREEN}No open LLM service ports detected.{_C.RESET}")
        duration_str = f"{scan_elapsed:.1f}s"

        # Still generate a report
        _step(step, total_steps, "Generating report")
        report_path = generate_report(
            [], scan_target, len(hosts), duration_str,
            local_detection=local_result,
        )
        _print(f"  {_C.GREEN}Report saved:{_C.RESET} {report_path}")
        _print(f"  {_C.DIM}Completed in {duration_str}{_C.RESET}")
        _prompt_open_report(report_path)
        _print()
        return

    _print(f"\n  {_C.GREEN}Found {len(open_ports)} open port(s).{_C.RESET}")

    # Step: Audit each service
    _step(step, total_steps, "Running security audit")
    _print(f"  {_C.DIM}Testing each service for security misconfigurations ...{_C.RESET}")
    _print()
    audit_results = audit_all(open_ports)
    total_elapsed = time.time() - start_time
    duration_str = f"{total_elapsed:.1f}s"

    # Display findings
    _display_summary(audit_results)
    step += 1

    # Step: Generate report
    _step(step, total_steps, "Generating report")
    report_path = generate_report(
        audit_results, scan_target, len(hosts), duration_str,
        local_detection=local_result,
    )
    _print(f"  {_C.GREEN}Report saved:{_C.RESET} {report_path}")
    _print(f"  {_C.DIM}Completed in {duration_str}{_C.RESET}")

    # Offer to open report
    _prompt_open_report(report_path)
    _print()
