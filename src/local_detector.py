"""Local machine deep-scan detector.

Finds LLM services on the local machine through multiple methods beyond
simple port scanning:

  1. Process scanning       -- psutil: find running LLM processes + their ports
  2. Listening port harvest -- psutil: discover ALL listening ports
  3. Config file discovery  -- find installed (possibly dormant) LLM platforms
  4. Environment variables  -- check for platform-specific env vars
  5. Docker enumeration     -- query Docker Engine API for LLM containers
"""

import json
import logging
import os
import platform
import socket
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger("llm_auditor")

# Try importing psutil — it's our main local-detection engine
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
    logger.debug("psutil not available; local process detection will be limited")


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

class LocalFinding:
    """A single discovery from local detection."""

    def __init__(self, method: str, platform_name: str, detail: str,
                 host: str | None = None, port: int | None = None,
                 status: str = "running", pid: int | None = None,
                 path: str | None = None):
        self.method = method           # e.g. "process", "config", "env", "docker", "port"
        self.platform_name = platform_name
        self.detail = detail
        self.host = host or "127.0.0.1"
        self.port = port
        self.status = status            # "running", "dormant", "container"
        self.pid = pid
        self.path = path

    def as_dict(self) -> dict[str, Any]:
        d = {
            "method": self.method,
            "platform": self.platform_name,
            "detail": self.detail,
            "host": self.host,
            "port": self.port,
            "status": self.status,
        }
        if self.pid:
            d["pid"] = self.pid
        if self.path:
            d["path"] = self.path
        return d

    def __repr__(self) -> str:
        port_str = f":{self.port}" if self.port else ""
        return f"<{self.platform_name} [{self.status}] via {self.method}{port_str}>"


# ---------------------------------------------------------------------------
# 1) Process scanning
# ---------------------------------------------------------------------------

def _scan_processes(process_map: dict[str, str]) -> list[LocalFinding]:
    """Find running processes that match known LLM platform names."""
    if not HAS_PSUTIL:
        return _scan_processes_fallback(process_map)

    findings: list[LocalFinding] = []
    seen_pids: set[int] = set()

    for proc in psutil.process_iter(["pid", "name", "cmdline", "exe"]):
        try:
            info = proc.info
            pid = info["pid"]
            if pid in seen_pids:
                continue

            pname = (info.get("name") or "").lower()
            exe_path = (info.get("exe") or "").lower()
            cmdline = info.get("cmdline") or []
            cmdline_str = " ".join(cmdline).lower()

            matched_platform = None

            # Check process name (exact match only)
            if pname in process_map:
                matched_platform = process_map[pname]
            else:
                # Check exe path basename (exact match against known names)
                if exe_path:
                    exe_basename = os.path.basename(exe_path)
                    if exe_basename in process_map:
                        matched_platform = process_map[exe_basename]

            # Also detect Python-based LLM servers via cmdline
            if not matched_platform and pname in ("python", "python.exe",
                                                    "python3", "python3.exe"):
                if "vllm" in cmdline_str:
                    matched_platform = "vLLM"
                elif "text-generation" in cmdline_str or "text_generation" in cmdline_str:
                    matched_platform = "text-generation-webui"
                elif "localai" in cmdline_str:
                    matched_platform = "LocalAI"

            if matched_platform:
                seen_pids.add(pid)
                # Try to find what port this process is listening on
                listen_port = _get_process_listen_port(pid)
                findings.append(LocalFinding(
                    method="process",
                    platform_name=matched_platform,
                    detail=f"Process '{info.get('name', '?')}' (PID {pid})",
                    port=listen_port,
                    status="running",
                    pid=pid,
                    path=info.get("exe"),
                ))
                logger.debug("Process match: %s -> %s (PID %d, port %s)",
                             pname, matched_platform, pid, listen_port)

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return findings


def _scan_processes_fallback(process_map: dict[str, str]) -> list[LocalFinding]:
    """Fallback process scan using tasklist (Windows) or ps (Unix)."""
    findings: list[LocalFinding] = []
    try:
        if platform.system() == "Windows":
            result = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=10,
            )
            for line in result.stdout.strip().splitlines():
                parts = line.strip('"').split('","')
                if len(parts) >= 2:
                    pname = parts[0].lower()
                    try:
                        pid = int(parts[1])
                    except ValueError:
                        continue
                    if pname in process_map:
                        findings.append(LocalFinding(
                            method="process",
                            platform_name=process_map[pname],
                            detail=f"Process '{parts[0]}' (PID {pid})",
                            status="running",
                            pid=pid,
                        ))
        else:
            result = subprocess.run(
                ["ps", "aux"], capture_output=True, text=True, timeout=10,
            )
            for line in result.stdout.splitlines()[1:]:
                lower = line.lower()
                for proc_key, plat_name in process_map.items():
                    if proc_key in lower:
                        findings.append(LocalFinding(
                            method="process",
                            platform_name=plat_name,
                            detail=f"Detected in ps output: {line.strip()[:100]}",
                            status="running",
                        ))
                        break
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        logger.debug("Fallback process scan failed: %s", exc)

    return findings


def _get_process_listen_port(pid: int) -> int | None:
    """Get the most relevant TCP listening port for a given PID.

    Prefers ports in the known LLM port range; falls back to the first
    listening port found.
    """
    if not HAS_PSUTIL:
        return None
    try:
        from .platforms import EXTENDED_LLM_PORTS
        ports: list[int] = []
        for conn in psutil.net_connections(kind="tcp"):
            if conn.pid == pid and conn.status == "LISTEN":
                ports.append(conn.laddr.port)
        if not ports:
            return None
        # Prefer known LLM ports
        for p in ports:
            if p in EXTENDED_LLM_PORTS:
                return p
        return ports[0]
    except (psutil.AccessDenied, OSError):
        pass
    return None


# ---------------------------------------------------------------------------
# 2) Listening port harvest
# ---------------------------------------------------------------------------

def _harvest_listening_ports() -> list[LocalFinding]:
    """Discover ALL TCP ports listening on the local machine.

    Returns findings for ports that could be LLM services (heuristic:
    ports in the common LLM range).
    """
    if not HAS_PSUTIL:
        return _harvest_listening_ports_fallback()

    from .platforms import EXTENDED_LLM_PORTS, get_platform_by_port

    findings: list[LocalFinding] = []
    seen_ports: set[int] = set()

    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status != "LISTEN":
                continue
            port = conn.laddr.port
            ip = conn.laddr.ip

            if port in seen_ports:
                continue
            seen_ports.add(port)

            # Check if it's on the extended LLM port list
            if port in EXTENDED_LLM_PORTS:
                candidates = get_platform_by_port(port)
                plat_name = candidates[0]["name"] if candidates else "Possible LLM service"

                # Determine binding
                if ip in ("0.0.0.0", "::", ""):
                    bind_desc = "all interfaces (0.0.0.0)"
                elif ip in ("127.0.0.1", "::1"):
                    bind_desc = "localhost only"
                else:
                    bind_desc = f"interface {ip}"

                pid = conn.pid
                proc_name = ""
                if pid:
                    try:
                        proc_name = f" ({psutil.Process(pid).name()})"
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                findings.append(LocalFinding(
                    method="port",
                    platform_name=plat_name,
                    detail=f"Port {port} listening on {bind_desc}{proc_name}",
                    host=ip if ip not in ("0.0.0.0", "::", "") else "127.0.0.1",
                    port=port,
                    status="running",
                    pid=pid,
                ))
                logger.debug("Listening port: %s:%d (PID %s)%s",
                             ip, port, pid, proc_name)
    except (psutil.AccessDenied, OSError) as exc:
        logger.debug("Port harvest via psutil failed: %s", exc)

    return findings


def _harvest_listening_ports_fallback() -> list[LocalFinding]:
    """Fallback port harvest using netstat."""
    from .platforms import EXTENDED_LLM_PORTS, get_platform_by_port

    findings: list[LocalFinding] = []
    try:
        if platform.system() == "Windows":
            result = subprocess.run(
                ["netstat", "-an", "-p", "TCP"],
                capture_output=True, text=True, timeout=10,
            )
        else:
            result = subprocess.run(
                ["netstat", "-tlnp"],
                capture_output=True, text=True, timeout=10,
            )

        for line in result.stdout.splitlines():
            lower = line.lower()
            if "listen" not in lower:
                continue
            parts = line.split()
            for part in parts:
                if ":" in part:
                    try:
                        port = int(part.rsplit(":", 1)[1])
                        if port in EXTENDED_LLM_PORTS:
                            candidates = get_platform_by_port(port)
                            plat_name = candidates[0]["name"] if candidates else "Possible LLM service"
                            findings.append(LocalFinding(
                                method="port",
                                platform_name=plat_name,
                                detail=f"Port {port} listening (detected via netstat)",
                                port=port,
                                status="running",
                            ))
                    except (ValueError, IndexError):
                        continue
                    break

    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        logger.debug("Fallback port harvest failed: %s", exc)

    return findings


# ---------------------------------------------------------------------------
# 3) Config file / installation discovery (finds dormant LLMs)
# ---------------------------------------------------------------------------

def _scan_config_files() -> list[LocalFinding]:
    """Check known file system paths for installed LLM platforms."""
    from .platforms import PLATFORMS

    findings: list[LocalFinding] = []

    for plat in PLATFORMS:
        for cfg_path in plat.get("config_paths", []):
            p = Path(cfg_path)
            if p.exists():
                # Gather extra detail
                detail_parts = [f"Installation found at: {cfg_path}"]

                if p.is_dir():
                    # Count files / check for models
                    try:
                        items = list(p.iterdir())
                        detail_parts.append(f"({len(items)} items)")
                        # Look for model files
                        model_exts = {".gguf", ".bin", ".safetensors", ".ggml", ".pt", ".pth"}
                        models = [f for f in p.rglob("*") if f.suffix.lower() in model_exts]
                        if models:
                            detail_parts.append(f"Contains {len(models)} model file(s)")
                    except (PermissionError, OSError):
                        pass

                findings.append(LocalFinding(
                    method="config",
                    platform_name=plat["name"],
                    detail=" ".join(detail_parts),
                    port=plat["default_port"],
                    status="dormant",
                    path=cfg_path,
                ))
                logger.debug("Config path found: %s -> %s", cfg_path, plat["name"])
                break  # One match per platform is enough

    return findings


# ---------------------------------------------------------------------------
# 4) Environment variable inspection
# ---------------------------------------------------------------------------

def _scan_env_vars() -> list[LocalFinding]:
    """Check for LLM-platform-specific environment variables."""
    from .platforms import PLATFORMS

    findings: list[LocalFinding] = []

    for plat in PLATFORMS:
        found_vars: list[str] = []
        for var in plat.get("env_vars", []):
            val = os.environ.get(var)
            if val is not None:
                found_vars.append(f"{var}={val}")
                logger.debug("Env var found: %s=%s -> %s", var, val, plat["name"])

        if found_vars:
            # Try to extract host:port from env vars
            port = plat["default_port"]
            host = "127.0.0.1"
            host_var = os.environ.get(f"{plat['name'].upper().replace(' ', '_')}_HOST", "")
            if not host_var:
                host_var = os.environ.get("OLLAMA_HOST", "") if plat["name"] == "Ollama" else ""
            if host_var:
                if ":" in host_var:
                    parts = host_var.rsplit(":", 1)
                    host = parts[0] or "127.0.0.1"
                    try:
                        port = int(parts[1])
                    except ValueError:
                        pass

            findings.append(LocalFinding(
                method="env",
                platform_name=plat["name"],
                detail=f"Environment variables set: {', '.join(found_vars)}",
                host=host,
                port=port,
                status="configured",
            ))

    return findings


# ---------------------------------------------------------------------------
# 5) Docker container enumeration
# ---------------------------------------------------------------------------

def _scan_docker() -> list[LocalFinding]:
    """Query the Docker Engine API for running LLM containers."""
    findings: list[LocalFinding] = []

    # Method A: try the Docker CLI (works everywhere Docker is installed)
    try:
        result = subprocess.run(
            ["docker", "ps", "--format", "{{json .}}"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode != 0:
            logger.debug("docker ps failed (rc=%d): %s", result.returncode,
                         result.stderr.strip())
            return findings

        from .platforms import get_all_docker_images

        image_map = get_all_docker_images()

        for line in result.stdout.strip().splitlines():
            if not line.strip():
                continue
            try:
                container = json.loads(line)
            except json.JSONDecodeError:
                continue

            image = container.get("Image", "").lower()
            names = container.get("Names", "")
            ports_str = container.get("Ports", "")
            state = container.get("State", container.get("Status", ""))

            matched_platform = None
            for img_prefix, plat_name in image_map.items():
                if img_prefix in image:
                    matched_platform = plat_name
                    break

            if not matched_platform:
                # Check container names for LLM keywords
                lower_names = names.lower()
                for keyword in ("ollama", "localai", "vllm", "llama", "lmstudio"):
                    if keyword in lower_names or keyword in image:
                        matched_platform = keyword.title()
                        break

            if matched_platform:
                # Parse port mapping (e.g. "0.0.0.0:11434->11434/tcp")
                host_port = _parse_docker_port(ports_str)
                findings.append(LocalFinding(
                    method="docker",
                    platform_name=matched_platform,
                    detail=f"Container '{names}' (image: {container.get('Image', '?')})",
                    port=host_port,
                    status="container",
                ))
                logger.debug("Docker container: %s -> %s (port %s)",
                             image, matched_platform, host_port)

    except FileNotFoundError:
        logger.debug("Docker CLI not found; skipping container enumeration")
    except subprocess.TimeoutExpired:
        logger.debug("Docker CLI timed out")
    except OSError as exc:
        logger.debug("Docker enumeration error: %s", exc)

    return findings


def _parse_docker_port(ports_str: str) -> int | None:
    """Extract the first host port from a Docker Ports string like '0.0.0.0:11434->11434/tcp'."""
    if not ports_str:
        return None
    for segment in ports_str.split(","):
        segment = segment.strip()
        if "->" in segment:
            host_part = segment.split("->")[0]
            if ":" in host_part:
                try:
                    return int(host_part.rsplit(":", 1)[1])
                except (ValueError, IndexError):
                    pass
    return None


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def run_local_detection() -> dict[str, Any]:
    """Run all local detection methods and return a consolidated report.

    Returns:
        {
            "findings": [LocalFinding.as_dict(), ...],
            "active_ports": [(host, port), ...],    # for feeding into the auditor
            "dormant": [LocalFinding.as_dict(), ...],
            "summary": {
                "total": int,
                "running": int,
                "dormant": int,
                "configured": int,
                "container": int,
                "psutil_available": bool,
            }
        }
    """
    from .platforms import get_all_process_names

    logger.info("Running local machine deep-scan ...")

    process_map = get_all_process_names()
    all_findings: list[LocalFinding] = []

    # 1) Process scan
    logger.info("  [1/5] Scanning running processes ...")
    proc_findings = _scan_processes(process_map)
    all_findings.extend(proc_findings)

    # 2) Listening port harvest
    logger.info("  [2/5] Harvesting listening ports ...")
    port_findings = _harvest_listening_ports()
    all_findings.extend(port_findings)

    # 3) Config / installation scan
    logger.info("  [3/5] Checking for installed LLM platforms ...")
    config_findings = _scan_config_files()
    all_findings.extend(config_findings)

    # 4) Environment variables
    logger.info("  [4/5] Inspecting environment variables ...")
    env_findings = _scan_env_vars()
    all_findings.extend(env_findings)

    # 5) Docker
    logger.info("  [5/5] Checking Docker containers ...")
    docker_findings = _scan_docker()
    all_findings.extend(docker_findings)

    # Deduplicate active ports (merge from process + port + docker findings)
    active_ports: set[tuple[str, int]] = set()
    dormant: list[dict] = []

    for f in all_findings:
        if f.port and f.status in ("running", "container"):
            active_ports.add((f.host, f.port))
        elif f.status == "dormant":
            dormant.append(f.as_dict())

    # Summary
    summary = {
        "total": len(all_findings),
        "running": sum(1 for f in all_findings if f.status == "running"),
        "dormant": sum(1 for f in all_findings if f.status == "dormant"),
        "configured": sum(1 for f in all_findings if f.status == "configured"),
        "container": sum(1 for f in all_findings if f.status == "container"),
        "psutil_available": HAS_PSUTIL,
    }

    logger.info("  Local scan complete: %d finding(s) "
                "(%d running, %d dormant, %d configured, %d container)",
                summary["total"], summary["running"], summary["dormant"],
                summary["configured"], summary["container"])

    return {
        "findings": [f.as_dict() for f in all_findings],
        "active_ports": sorted(active_ports),
        "dormant": dormant,
        "summary": summary,
    }
