"""Platform definitions for known local LLM services."""

import os
import sys


def _home(*parts):
    """Build a path under the user's home directory."""
    return os.path.join(os.path.expanduser("~"), *parts)


def _appdata(*parts):
    """Build a path under %APPDATA% (Windows) or ~/.config (Linux/Mac)."""
    if sys.platform == "win32":
        base = os.environ.get("APPDATA", _home("AppData", "Roaming"))
    else:
        base = os.environ.get("XDG_CONFIG_HOME", _home(".config"))
    return os.path.join(base, *parts)


def _localappdata(*parts):
    """Build a path under %LOCALAPPDATA% (Windows) or ~/.local/share (Linux/Mac)."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA", _home("AppData", "Local"))
    else:
        base = os.environ.get("XDG_DATA_HOME", _home(".local", "share"))
    return os.path.join(base, *parts)


PLATFORMS = [
    {
        "name": "Ollama",
        "default_port": 11434,
        "detection": [
            {"method": "GET", "path": "/api/version", "fingerprint": "version"},
        ],
        "audit_endpoints": {
            "models": {"method": "GET", "path": "/api/tags"},
            "model_info": {"method": "POST", "path": "/api/show"},
            "generate": {"method": "POST", "path": "/api/generate"},
            "pull": {"method": "POST", "path": "/api/pull"},
            "version": {"method": "GET", "path": "/api/version"},
        },
        # --- Local detection metadata ---
        "process_names": ["ollama", "ollama.exe", "ollama_llama_server",
                          "ollama_llama_server.exe"],
        "config_paths": [
            _home(".ollama"),
            _home(".ollama", "models"),
            _localappdata("Ollama"),
            _localappdata("Programs", "Ollama"),
        ],
        "env_vars": ["OLLAMA_HOST", "OLLAMA_ORIGINS", "OLLAMA_MODELS",
                      "OLLAMA_NUM_PARALLEL", "OLLAMA_DEBUG"],
        "docker_images": ["ollama/ollama", "ghcr.io/ollama/ollama"],
        "server_header_hint": "ollama",
    },
    {
        "name": "LocalAI",
        "default_port": 8080,
        "detection": [
            {"method": "GET", "path": "/v1/models", "fingerprint": "data"},
            {"method": "GET", "path": "/readyz", "fingerprint": None},
        ],
        "audit_endpoints": {
            "models": {"method": "GET", "path": "/v1/models"},
            "chat": {"method": "POST", "path": "/v1/chat/completions"},
            "version": {"method": "GET", "path": "/v1/models"},
        },
        "process_names": ["local-ai", "local-ai.exe", "localai"],
        "config_paths": [],
        "env_vars": [],
        "docker_images": ["localai/localai", "quay.io/go-skynet/local-ai"],
        "server_header_hint": "localai",
    },
    {
        "name": "LM Studio",
        "default_port": 1234,
        "detection": [
            {"method": "GET", "path": "/v1/models", "fingerprint": "data"},
        ],
        "audit_endpoints": {
            "models": {"method": "GET", "path": "/v1/models"},
            "chat": {"method": "POST", "path": "/v1/chat/completions"},
        },
        "process_names": ["lms", "lms.exe", "LM Studio", "LM Studio.exe",
                          "lmstudio", "lmstudio.exe"],
        "config_paths": [
            _appdata("LM-Studio"),
            _appdata("lmstudio"),
            _home(".lmstudio"),
            _home(".cache", "lm-studio"),
        ],
        "env_vars": [],
        "docker_images": [],
        "server_header_hint": "lm studio",
    },
    {
        "name": "llama.cpp",
        "default_port": 8080,
        "detection": [
            {"method": "GET", "path": "/health", "fingerprint": "status"},
        ],
        "audit_endpoints": {
            "models": {"method": "GET", "path": "/v1/models"},
            "chat": {"method": "POST", "path": "/v1/chat/completions"},
            "health": {"method": "GET", "path": "/health"},
        },
        "process_names": ["llama-server", "llama-server.exe", "llama-cli",
                          "llama-cli.exe", "llama-cpp-server",
                          "llama-cpp-server.exe"],
        "config_paths": [],
        "env_vars": [],
        "docker_images": ["ghcr.io/ggerganov/llama.cpp"],
        "server_header_hint": "llama.cpp",
    },
    {
        "name": "vLLM",
        "default_port": 8000,
        "detection": [
            {"method": "GET", "path": "/v1/models", "fingerprint": "data"},
            {"method": "GET", "path": "/version", "fingerprint": "version"},
        ],
        "audit_endpoints": {
            "models": {"method": "GET", "path": "/v1/models"},
            "chat": {"method": "POST", "path": "/v1/chat/completions"},
            "version": {"method": "GET", "path": "/version"},
        },
        "process_names": ["vllm", "vllm.exe"],
        "config_paths": [],
        "env_vars": ["VLLM_HOST", "VLLM_PORT"],
        "docker_images": ["vllm/vllm-openai"],
        "server_header_hint": "vllm",
    },
    {
        "name": "text-generation-webui",
        "default_port": 7860,
        "detection": [
            {"method": "GET", "path": "/", "fingerprint": "gradio"},
        ],
        "audit_endpoints": {
            "api": {"method": "GET", "path": "/api/v1/model"},
            "generate": {"method": "POST", "path": "/api/v1/generate"},
        },
        "process_names": ["text-generation", "text-generation-webui"],
        "config_paths": [],
        "env_vars": [],
        "docker_images": ["atinoda/text-generation-webui"],
        "server_header_hint": "gradio",
    },
]

# Extended port list: known defaults + common dev ports used for LLM servers
KNOWN_LLM_PORTS = sorted({p["default_port"] for p in PLATFORMS})
EXTENDED_LLM_PORTS = sorted(set(KNOWN_LLM_PORTS + [
    3000, 3001, 5000, 5001, 8888, 9090, 11435,
]))


def get_all_ports() -> list[int]:
    """Return a sorted list of unique default ports across all platforms."""
    return KNOWN_LLM_PORTS


def get_extended_ports() -> list[int]:
    """Return an extended list including common alternative ports."""
    return EXTENDED_LLM_PORTS


def get_platform_by_port(port: int) -> list[dict]:
    """Return all platforms that use the given default port."""
    return [p for p in PLATFORMS if p["default_port"] == port]


def get_all_process_names() -> dict[str, str]:
    """Return {lowercase_process_name: platform_name} for all platforms."""
    mapping = {}
    for p in PLATFORMS:
        for name in p.get("process_names", []):
            mapping[name.lower()] = p["name"]
    return mapping


def get_all_docker_images() -> dict[str, str]:
    """Return {image_prefix: platform_name} for all platforms."""
    mapping = {}
    for p in PLATFORMS:
        for img in p.get("docker_images", []):
            mapping[img.lower()] = p["name"]
    return mapping
