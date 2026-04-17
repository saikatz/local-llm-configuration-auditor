# Local LLM Configuration Auditor

> **You downloaded Ollama, pulled a model, and started chatting. But did you check who else on your network can too?**

Most local LLM platforms ship with **zero authentication** and bind to all interfaces by default. That means your private AI assistant might actually be everyone's AI assistant — your roommate, your coworkers, or anyone on your Wi-Fi.

This tool finds every LLM running on your machine (or your network), checks if it's misconfigured, and tells you exactly what to fix — before someone else finds it first.

## Why This Exists

The local AI boom is real. Ollama has millions of downloads. LM Studio runs on every developer's laptop. vLLM powers production inference. But security hasn't kept up:

- **Ollama** binds to `0.0.0.0:11434` with no auth — anyone can pull models, read your prompts, and run inference on your GPU
- **LM Studio** exposes an OpenAI-compatible API with no access controls
- **Most platforms** leak their version, list all loaded models, and expose system prompts through their APIs

This tool scans for all of that in seconds and generates a detailed report with fix recommendations.

## Features

- **One-command scan** — just run `python run.py` and pick a target
- **Deep local detection** — finds LLMs even if they're installed but not running (dormant detection via config files, environment variables, Docker containers)
- **7 security checks** per service, from critical (no auth) to low (version disclosure)
- **6 platforms supported** — Ollama, LocalAI, LM Studio, llama.cpp, vLLM, text-generation-webui
- **Smart identification** — fingerprints services through API probing, HTTP headers, OpenAPI docs, and model metadata
- **Color-coded terminal output** with step-by-step progress
- **HTML report** — dark-themed, detailed, ready to share with your team
- **Minimal dependencies** — just `requests` and optionally `psutil`

## Quick Start

```bash
git clone https://github.com/saikatz/local-llm-configuration-auditor.git
cd local-llm-configuration-auditor
pip install -r requirements.txt
python run.py
```

On Windows, you can also double-click `start.bat`.

## What It Checks

### Security Audit (per service)

| # | Check | Severity | What It Means |
|---|---|---|---|
| 1 | Unauthenticated API Access | CRITICAL | Anyone can use your LLM without credentials |
| 2 | Unauthorized Model Pull | CRITICAL | Attackers can download arbitrary models via Ollama's `/api/pull` |
| 3 | Model Enumeration | HIGH | All loaded models are visible to anyone |
| 4 | System Prompt Extraction | HIGH | Your model's system prompts and configs are exposed |
| 5 | Non-Localhost Binding | HIGH | Service is reachable from outside your machine |
| 6 | CORS Misconfiguration | MEDIUM | `Access-Control-Allow-Origin: *` enables browser-based attacks |
| 7 | Version Disclosure | LOW | Software version is exposed (useful for targeted exploits) |

### Local Machine Deep-Scan

When scanning localhost, the tool goes beyond port scanning:

| Method | What It Finds |
|---|---|
| **Process Scanning** | Running LLM processes with PID and listening ports (via `psutil`) |
| **Listening Port Harvest** | All ports in use by LLM-related processes, including non-default ports |
| **Config File Discovery** | Installed platforms by checking known config paths and model directories |
| **Environment Variables** | Platform-specific env vars (e.g., `OLLAMA_HOST`, `OLLAMA_ORIGINS`) |
| **Docker Enumeration** | Containerized LLM deployments with port mappings |

Dormant installs are flagged — an LLM that isn't running today may still contain model files and configuration worth reviewing.

## Supported Platforms

| Platform | Default Port | Also Scanned |
|---|---|---|
| Ollama | 11434 | 11435 |
| LocalAI | 8080 | 3001 |
| LM Studio | 1234 | — |
| llama.cpp | 8080 | — |
| vLLM | 8000 | 8888 |
| text-generation-webui | 7860 | 5000, 5001 |

Localhost mode also probes ports 3000, 9090, and other common dev ports.

## Requirements

- Python 3.8+
- `requests` — HTTP probing
- `psutil` (recommended) — enables process scanning and port harvesting; gracefully degrades without it

## Usage

```bash
python run.py
```

Choose a scan mode:

1. **This machine** — deep-scans your machine (processes, configs, Docker, env vars) + extended port scan
2. **Full subnet** — auto-detects your LAN and scans the entire `/24` subnet
3. **Custom target** — enter a specific IP or CIDR range

### Output

- **Terminal** — color-coded findings with severity breakdown
- **HTML report** — saved to `reports/` with a dark-themed layout
- **Log file** — full debug log saved to `logs/`

After the scan, you'll be prompted to open the HTML report in your browser.

## Project Structure

```
run.py                  Entry point
start.bat               Windows double-click launcher
requirements.txt        Python dependencies
src/
  cli.py                Interactive prompts, color output, step-by-step flow
  scanner.py            Async TCP port scanning
  auditor.py            Platform identification + 7 security checks
  local_detector.py     Deep local machine scan (5 detection methods)
  platforms.py          Platform registry (ports, endpoints, process names, config paths)
  network.py            Local IP and subnet utilities
  report.py             HTML report generator
  logger_setup.py       Logging configuration
templates/
  report_template.html  Dark-themed HTML report template
tests/
  mock_ollama.py        Mock Ollama server for testing
```

## Disclaimer

**This tool is for authorized security auditing only.** Only scan networks and systems you own or have explicit written permission to test. Unauthorized scanning may violate local laws. The authors are not responsible for misuse.

## License

[MIT](LICENSE)
