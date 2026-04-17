#!/usr/bin/env python3
"""Local LLM Configuration Auditor -- Entry Point.

Scans your local network for exposed AI model endpoints (Ollama, LocalAI,
LM Studio, llama.cpp, vLLM, text-generation-webui) and performs security
configuration checks.

Usage:
    python run.py          (or double-click start.bat on Windows)
"""

import sys

# Quick Python version guard
if sys.version_info < (3, 8):
    print("\n  ERROR: Python 3.8 or higher is required.")
    print(f"  You are running Python {sys.version_info.major}.{sys.version_info.minor}.")
    print("  Download the latest version from https://www.python.org/downloads/\n")
    sys.exit(1)

# Check that 'requests' is installed before importing anything else
try:
    import requests  # noqa: F401
except ImportError:
    print("\n  ERROR: Required package 'requests' is not installed.")
    print("  Run this command first:\n")
    print("    pip install -r requirements.txt\n")
    sys.exit(1)

from src.logger_setup import setup_logger


def main() -> None:
    logger = setup_logger()
    logger.debug("=" * 60)
    logger.debug("Local LLM Configuration Auditor -- session start")
    logger.debug("Python %s on %s", sys.version, sys.platform)
    logger.debug("=" * 60)

    try:
        from src.cli import main as cli_main
        cli_main()

    except KeyboardInterrupt:
        print("\n\n  Scan cancelled by user. Goodbye!\n")
        logger.info("Scan cancelled by user (KeyboardInterrupt).")

    except Exception as exc:
        logger.exception("Unhandled error: %s", exc)
        print(f"\n  An unexpected error occurred: {exc}")
        print("  Check the log file in the logs/ folder for details.\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
