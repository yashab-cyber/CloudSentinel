#!/usr/bin/env python3
"""CloudSentinel SQLite All-in-One Bootstrapper and Runtime Launcher.

Uses only the Python standard library so it can run on a clean host before any
project dependencies exist, verify system/file/package prerequisites, install
missing dependencies when needed, interactively configure `.env` and runtime
options for SQLite mode, apply database migrations, prepare the Next.js build,
and launch + supervise the full backend and frontend stack.
"""

from __future__ import annotations

import argparse
import getpass
import importlib.metadata
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
FRONTEND_DIR = ROOT_DIR / "frontend"
ENV_FILE = ROOT_DIR / ".env"
ENV_EXAMPLE_FILE = ROOT_DIR / ".env.example"
DEFAULT_DATA_DIR = ROOT_DIR / "data"
DEFAULT_SQLITE_DB = DEFAULT_DATA_DIR / "cloudsentinel.db"
DEFAULT_OBJECTS_DIR = DEFAULT_DATA_DIR / "objects"
BUILD_META_FILE = FRONTEND_DIR / ".next" / ".start_build_meta.json"

MIN_PYTHON = (3, 12)
MIN_NODE_MAJOR = 18

REQUIRED_PROJECT_FILES = [
    BACKEND_DIR / "requirements.txt",
    BACKEND_DIR / "alembic.ini",
    BACKEND_DIR / "app" / "main.py",
    FRONTEND_DIR / "package.json",
    FRONTEND_DIR / "next.config.ts",
]

PLACEHOLDER_MARKERS = (
    "replace_with_",
    "change_me",
    "dev-only",
)


def _supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code: str, text: str) -> str:
    if not _supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def log_section(title: str) -> None:
    bar = "=" * 72
    print(f"\n{_c('36;1', bar)}\n{_c('36;1', f'  {title}')}\n{_c('36;1', bar)}")


def log_info(msg: str) -> None:
    print(f"{_c('34', '[INFO]')} {msg}")


def log_ok(msg: str) -> None:
    print(f"{_c('32', '[OK]  ')} {msg}")


def log_warn(msg: str) -> None:
    print(f"{_c('33', '[WARN]')} {msg}")


def log_err(msg: str) -> None:
    print(f"{_c('31', '[ERR] ')} {msg}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Interactive Prompt Helpers
# ---------------------------------------------------------------------------

def prompt_text(
    question: str,
    default: str = "",
    *,
    non_interactive: bool = False,
    secret: bool = False,
    validator: Any = None,
) -> str:
    """Prompt the user cleanly, returning `default` in non-interactive mode or on empty Enter."""
    if non_interactive:
        return default

    display_default = "****" if (secret and default) else default
    suffix = f" [{display_default}]" if display_default else ""
    prompt_str = f"{_c('35', '?')} {question}{suffix}: "

    while True:
        try:
            raw = getpass.getpass(prompt_str) if secret else input(prompt_str)
        except EOFError:
            return default
        value = raw.strip()
        if not value:
            value = default
        if validator is not None:
            err = validator(value)
            if err:
                log_warn(err)
                continue
        return value


def prompt_yes_no(
    question: str,
    *,
    default: bool = True,
    non_interactive: bool = False,
) -> bool:
    """Prompt for a boolean decision with [Y/n] or [y/N]."""
    if non_interactive:
        return default
    hint = "Y/n" if default else "y/N"
    while True:
        try:
            raw = input(f"{_c('35', '?')} {question} [{hint}]: ").strip().lower()
        except EOFError:
            return default
        if not raw:
            return default
        if raw in ("y", "yes", "true", "1"):
            return True
        if raw in ("n", "no", "false", "0"):
            return False
        log_warn("Please enter 'y' or 'n'.")


def prompt_choice(
    question: str,
    choices: tuple[str, ...],
    default: str,
    *,
    non_interactive: bool = False,
) -> str:
    """Prompt until one of `choices` is selected."""
    if non_interactive:
        return default
    joined = "/".join(choices)
    while True:
        val = prompt_text(f"{question} ({joined})", default=default, non_interactive=False).lower()
        if val in choices:
            return val
        log_warn(f"Invalid choice '{val}'. Choose one of: {', '.join(choices)}")


# ---------------------------------------------------------------------------
# .env Parsing & Serialization
# ---------------------------------------------------------------------------

def parse_env_file(path: Path) -> dict[str, str]:
    """Read key=value pairs from an env file without executing shell code."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
            val = val[1:-1]
        values[key] = val
    return values


def _format_env_value(val: str) -> str:
    if not val:
        return ""
    if any(ch in val for ch in (" ", "#", "$", '"', "'", "\n")):
        escaped = val.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return val


def write_env_file(path: Path, values: dict[str, str]) -> None:
    """Write structured `.env` configuration atomically with restrictive permissions."""
    ordered_sections: list[tuple[str, list[str]]] = [
        ("Application", ["APP_ENV", "APP_NAME", "DEBUG", "API_V1_PREFIX", "BACKEND_HOST", "BACKEND_PORT", "FRONTEND_PORT", "FRONTEND_MODE"]),
        ("Database (SQLite Mode)", ["DATABASE_URL", "DATABASE_SYNC_URL", "DB_FALLBACK_TO_SQLITE", "SQLITE_DATABASE_PATH", "DB_POOL_SIZE", "DB_MAX_OVERFLOW"]),
        ("Redis & Background Workers", ["REDIS_URL", "CELERY_BROKER_URL", "CELERY_RESULT_BACKEND", "CELERY_TASK_ALWAYS_EAGER"]),
        ("Cryptography & Auth", ["JWT_SECRET_KEY", "JWT_ALGORITHM", "ACCESS_TOKEN_EXPIRE_MINUTES", "REFRESH_TOKEN_EXPIRE_DAYS", "CREDENTIAL_ENCRYPTION_KEY", "CREDENTIAL_KEY_VERSION"]),
        ("CORS & HTTP Security", ["CORS_ORIGINS", "MAX_REQUEST_BYTES", "RATE_LIMIT_REQUESTS_PER_MINUTE", "AUTH_RATE_LIMIT_PER_MINUTE", "ENABLE_HSTS"]),
        ("Object Storage", ["OBJECT_STORAGE_BACKEND", "OBJECT_STORAGE_LOCAL_DIR", "OBJECT_STORAGE_BUCKET", "OBJECT_STORAGE_ENDPOINT_URL", "OBJECT_STORAGE_ACCESS_KEY", "OBJECT_STORAGE_SECRET_KEY", "OBJECT_STORAGE_REGION"]),
        ("Policy Engine (OPA)", ["OPA_URL", "OPA_TIMEOUT_SECONDS"]),
        ("AI Investigation Provider", ["AI_DEFAULT_PROVIDER", "AI_API_KEY", "AI_MODEL", "AI_BASE_URL", "AI_TIMEOUT_SECONDS"]),
        ("SMTP Notifications", ["SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM_EMAIL", "SMTP_USE_TLS"]),
        ("Observability", ["OTEL_ENABLED", "OTEL_EXPORTER_OTLP_ENDPOINT", "LOG_LEVEL", "LOG_FORMAT"]),
        ("Frontend", ["NEXT_PUBLIC_API_URL"]),
    ]

    lines: list[str] = [
        "# CloudSentinel Environment Configuration (SQLite Local Stack)",
        "# Generated/managed by start.py - keep secrets private.",
        "",
    ]
    emitted: set[str] = set()
    for section, keys in ordered_sections:
        lines.append(f"# {section}")
        for key in keys:
            if key in values:
                lines.append(f"{key}={_format_env_value(values[key])}")
                emitted.add(key)
        lines.append("")

    remaining = [k for k in values if k not in emitted]
    if remaining:
        lines.append("# Custom Variables")
        for key in remaining:
            lines.append(f"{key}={_format_env_value(values[key])}")
        lines.append("")

    tmp_path = path.with_suffix(".env.tmp")
    tmp_path.write_text("\n".join(lines), encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    tmp_path.replace(path)


def is_placeholder_secret(val: str | None) -> bool:
    if not val or len(val) < 32:
        return True
    lower = val.lower()
    return any(marker in lower for marker in PLACEHOLDER_MARKERS)


# ---------------------------------------------------------------------------
# System Requirements & Tooling Checks
# ---------------------------------------------------------------------------

def _cmd_output(cmd: list[str], cwd: Path | None = None) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        return proc.returncode, proc.stdout.strip()
    except OSError as exc:
        return 127, str(exc)


def _find_compatible_python() -> Path | None:
    if sys.version_info >= MIN_PYTHON:
        return Path(sys.executable)
    for candidate in ("python3.14", "python3.13", "python3.12"):
        found = shutil.which(candidate)
        if not found:
            continue
        rc, out = _cmd_output([found, "-c", "import sys; print(sys.version_info[:2] >= (3, 12))"])
        if rc == 0 and out.strip() == "True":
            return Path(found)
    return None


def _detect_pkg_manager() -> tuple[str, list[str]] | None:
    if shutil.which("apt-get"):
        return "apt-get", ["apt-get", "update"]
    if shutil.which("dnf"):
        return "dnf", ["dnf", "install", "-y"]
    if shutil.which("yum"):
        return "yum", ["yum", "install", "-y"]
    if shutil.which("apk"):
        return "apk", ["apk", "add", "--no-cache"]
    if shutil.which("pacman"):
        return "pacman", ["pacman", "-S", "--noconfirm"]
    if shutil.which("brew"):
        return "brew", ["brew", "install"]
    return None


def _maybe_install_system_packages(
    missing_tools: list[str],
    *,
    non_interactive: bool,
    skip_install: bool,
) -> bool:
    if skip_install:
        return False

    mgr_info = _detect_pkg_manager()
    if mgr_info is None:
        log_err(
            f"Missing system tools ({', '.join(missing_tools)}) and no supported OS package manager was found."
        )
        return False

    mgr_name, _ = mgr_info
    sudo_prefix = [] if os.geteuid() == 0 or mgr_name == "brew" else (["sudo"] if shutil.which("sudo") else [])
    if os.geteuid() != 0 and mgr_name != "brew" and not sudo_prefix:
        log_err(f"Missing {', '.join(missing_tools)}. Run as root or install via your package manager ({mgr_name}).")
        return False

    pkg_map: dict[str, dict[str, list[str]]] = {
        "apt-get": {"node": ["nodejs", "npm"], "npm": ["npm"], "python-venv": ["python3-venv"]},
        "dnf": {"node": ["nodejs", "npm"], "npm": ["npm"], "python-venv": ["python3"]},
        "yum": {"node": ["nodejs", "npm"], "npm": ["npm"], "python-venv": ["python3"]},
        "apk": {"node": ["nodejs", "npm"], "npm": ["npm"], "python-venv": ["py3-virtualenv"]},
        "pacman": {"node": ["nodejs", "npm"], "npm": ["npm"], "python-venv": ["python"]},
        "brew": {"node": ["node"], "npm": ["node"], "python-venv": ["python@3.12"]},
    }

    os_pkgs: list[str] = []
    for tool in missing_tools:
        for p in pkg_map.get(mgr_name, {}).get(tool, []):
            if p not in os_pkgs:
                os_pkgs.append(p)
    if not os_pkgs:
        return False

    if not prompt_yes_no(
        f"Missing system requirement(s) [{', '.join(missing_tools)}]. Attempt install via {mgr_name} ({' '.join(os_pkgs)})?",
        default=True,
        non_interactive=non_interactive,
    ):
        return False

    if mgr_name == "apt-get":
        rc1, out1 = _cmd_output([*sudo_prefix, "apt-get", "update"])
        if rc1 != 0:
            log_warn(f"apt-get update returned {rc1}: {out1}")
        cmd = [*sudo_prefix, "apt-get", "install", "-y", *os_pkgs]
    elif mgr_name in ("dnf", "yum"):
        cmd = [*sudo_prefix, mgr_name, "install", "-y", *os_pkgs]
    elif mgr_name == "apk":
        cmd = [*sudo_prefix, "apk", "add", "--no-cache", *os_pkgs]
    elif mgr_name == "pacman":
        cmd = [*sudo_prefix, "pacman", "-S", "--noconfirm", *os_pkgs]
    else:
        cmd = ["brew", "install", *os_pkgs]

    log_info(f"Running: {' '.join(cmd)}")
    proc = subprocess.run(cmd, check=False)
    return proc.returncode == 0


def check_system_and_files(*, non_interactive: bool, skip_install: bool) -> Path:
    """Verify OS, Python 3.12+, Node.js, npm, project files, and local data directories."""
    log_section("1/6 Checking System Requirements & Repository Files")
    log_info(f"Platform: {platform.system()} {platform.release()} ({platform.machine()})")

    # 1. Core project files
    missing_files = [str(p.relative_to(ROOT_DIR)) for p in REQUIRED_PROJECT_FILES if not p.is_file()]
    if missing_files:
        log_err(f"Required repository files missing: {', '.join(missing_files)}")
        raise SystemExit(1)
    log_ok("All required backend & frontend project files verified.")

    # 2. Ensure local runtime directories exist
    DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
    DEFAULT_OBJECTS_DIR.mkdir(parents=True, exist_ok=True)
    log_ok(f"Runtime data directories ready ({DEFAULT_DATA_DIR}).")

    # 3. Python 3.12+ check
    base_python = _find_compatible_python()
    if base_python is None:
        log_err(
            f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required, found {sys.version.split()[0]}. "
            "Install Python 3.12+ and re-run start.py."
        )
        raise SystemExit(1)
    rc, py_ver = _cmd_output([str(base_python), "-c", "import sys; print(sys.version.split()[0])"])
    log_ok(f"Python {py_ver} ({base_python})")

    # 4. Node.js & npm check
    missing_sys: list[str] = []
    node_bin = shutil.which("node")
    npm_bin = shutil.which("npm")
    if not node_bin:
        missing_sys.append("node")
    if not npm_bin:
        missing_sys.append("npm")

    if missing_sys:
        log_warn(f"Missing Node.js tooling: {', '.join(missing_sys)}")
        if not _maybe_install_system_packages(
            missing_sys, non_interactive=non_interactive, skip_install=skip_install
        ):
            log_err("Node.js 18+ and npm are required for the Next.js frontend.")
            raise SystemExit(1)
        node_bin = shutil.which("node")
        npm_bin = shutil.which("npm")
        if not node_bin or not npm_bin:
            log_err("Node.js / npm still unavailable after install.")
            raise SystemExit(1)

    rc_node, node_ver = _cmd_output([node_bin, "-v"])
    rc_npm, npm_ver = _cmd_output([npm_bin, "-v"])
    major_match = re.match(r"v?(\d+)", node_ver)
    node_major = int(major_match.group(1)) if major_match else 0
    if rc_node != 0 or node_major < MIN_NODE_MAJOR:
        log_err(f"Node.js >= {MIN_NODE_MAJOR} is required (found '{node_ver}').")
        raise SystemExit(1)
    if rc_npm != 0:
        log_err(f"npm check failed: {npm_ver}")
        raise SystemExit(1)
    log_ok(f"Node.js {node_ver} & npm {npm_ver}")

    opa_bin = shutil.which("opa")
    if opa_bin:
        log_ok(f"Optional OPA CLI detected ({opa_bin}).")
    else:
        log_info("Optional OPA CLI not installed; CloudSentinel embedded Rego fallback will be used.")

    return base_python


# ---------------------------------------------------------------------------
# Python Environment & Dependency Verification
# ---------------------------------------------------------------------------

def _parse_requirements(req_path: Path) -> list[tuple[str, tuple[int, ...] | None]]:
    """Parse package distribution names and >= minimum versions from requirements.txt."""
    specs: list[tuple[str, tuple[int, ...] | None]] = []
    for raw in req_path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()
        # Strip extras and split operators
        match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?(.*)$", line)
        if not match:
            continue
        pkg_name = match.group(1)
        constraint = match.group(2).strip()
        min_ver: tuple[int, ...] | None = None
        gte_match = re.search(r">=\s*([0-9]+(?:\.[0-9]+)*)", constraint)
        if gte_match:
            min_ver = tuple(int(p) for p in gte_match.group(1).split("."))
        specs.append((pkg_name, min_ver))
    return specs


def _check_python_deps(python_exe: Path, req_path: Path) -> tuple[bool, list[str]]:
    """Verify requirements against `python_exe`'s environment without importing them in start.py."""
    specs = _parse_requirements(req_path)
    payload = json.dumps([[name, list(ver) if ver else None] for name, ver in specs])
    probe_code = (
        "import importlib.metadata as m, json, re, sys\n"
        "specs = json.loads(sys.argv[1])\n"
        "missing = []\n"
        "def norm(v):\n"
        "    nums = re.findall(r'^\\d+(?:\\.\\d+)*', v)\n"
        "    return tuple(int(x) for x in nums[0].split('.')) if nums else ()\n"
        "for name, min_ver in specs:\n"
        "    try:\n"
        "        installed = m.version(name)\n"
        "        if min_ver:\n"
        "            inst_t = norm(installed)\n"
        "            min_t = tuple(min_ver)\n"
        "            pad = max(len(inst_t), len(min_t))\n"
        "            if inst_t + (0,) * (pad - len(inst_t)) < min_t + (0,) * (pad - len(min_t)):\n"
        "                missing.append(f'{name} ({installed} < {\".\".join(map(str, min_t))})')\n"
        "    except m.PackageNotFoundError:\n"
        "        missing.append(name)\n"
        "print(json.dumps(missing))\n"
    )
    rc, out = _cmd_output([str(python_exe), "-c", probe_code, payload])
    if rc != 0:
        return False, [f"probe failed: {out}"]
    try:
        missing = json.loads(out.splitlines()[-1])
        return len(missing) == 0, missing
    except Exception:
        return False, [out]


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _is_externally_managed(python_exe: Path) -> bool:
    code = (
        "import pathlib, sysconfig\n"
        "stdlib = pathlib.Path(sysconfig.get_path('stdlib'))\n"
        "print((stdlib / 'EXTERNALLY-MANAGED').exists())\n"
    )
    rc, out = _cmd_output([str(python_exe), "-c", code])
    return rc == 0 and out.strip() == "True"


def ensure_backend_packages(
    base_python: Path,
    *,
    non_interactive: bool,
    skip_install: bool,
) -> Path:
    """Locate or create a Python environment and ensure all backend packages are installed."""
    log_section("2/6 Checking Backend Python Environment & Packages")
    req_file = BACKEND_DIR / "requirements.txt"

    # Prefer active VIRTUAL_ENV -> backend/.venv -> root .venv -> base_python
    candidates: list[Path] = []
    if os.environ.get("VIRTUAL_ENV"):
        candidates.append(_venv_python(Path(os.environ["VIRTUAL_ENV"])))
    for vdir in (BACKEND_DIR / ".venv", ROOT_DIR / ".venv"):
        vp = _venv_python(vdir)
        if vp.exists():
            candidates.append(vp)
    candidates.append(base_python)

    selected_py: Path | None = None
    for cand in candidates:
        ok, missing = _check_python_deps(cand, req_file)
        if ok:
            log_ok(f"All backend Python requirements satisfied using {cand}.")
            return cand
        if cand == candidates[0]:
            log_warn(f"Environment {cand} is missing {len(missing)} package(s): {', '.join(missing[:8])}")
            selected_py = cand

    if skip_install:
        log_err("Missing Python packages and --skip-install was passed.")
        raise SystemExit(1)

    target_py = selected_py or base_python
    # Avoid PEP 668 error when installing into an externally managed system python
    if target_py == base_python and _is_externally_managed(base_python):
        venv_dir = BACKEND_DIR / ".venv"
        log_info(f"System Python is PEP-668 externally managed; creating virtualenv at {venv_dir}...")
        rc, out = _cmd_output([str(base_python), "-m", "venv", str(venv_dir)])
        if rc != 0:
            log_warn(f"Failed creating venv: {out}")
            _maybe_install_system_packages(
                ["python-venv"], non_interactive=non_interactive, skip_install=skip_install
            )
            rc, out = _cmd_output([str(base_python), "-m", "venv", str(venv_dir)])
            if rc != 0:
                log_err(f"Unable to create virtualenv at {venv_dir}: {out}")
                raise SystemExit(1)
        target_py = _venv_python(venv_dir)
    elif target_py == base_python and not (BACKEND_DIR / ".venv").exists():
        if prompt_yes_no(
            f"Create an isolated virtualenv at {BACKEND_DIR / '.venv'} for missing packages?",
            default=True,
            non_interactive=non_interactive,
        ):
            venv_dir = BACKEND_DIR / ".venv"
            rc, out = _cmd_output([str(base_python), "-m", "venv", str(venv_dir)])
            if rc == 0:
                target_py = _venv_python(venv_dir)
            else:
                log_warn(f"Could not create venv ({out}); continuing with {base_python}.")

    # Ensure pip exists inside target_py
    rc_pip, _ = _cmd_output([str(target_py), "-m", "pip", "--version"])
    if rc_pip != 0:
        log_info("Bootstrapping pip via ensurepip...")
        subprocess.run([str(target_py), "-m", "ensurepip", "--upgrade"], check=True)

    if not prompt_yes_no(
        f"Install missing backend dependencies from {req_file.name} using {target_py}?",
        default=True,
        non_interactive=non_interactive,
    ):
        log_err("Cannot start backend without required Python dependencies.")
        raise SystemExit(1)

    log_info("Installing backend Python dependencies...")
    res = subprocess.run(
        [str(target_py), "-m", "pip", "install", "-r", str(req_file)],
        cwd=str(BACKEND_DIR),
        check=False,
    )
    if res.returncode != 0:
        log_err("pip install failed.")
        raise SystemExit(res.returncode)

    ok, missing = _check_python_deps(target_py, req_file)
    if not ok:
        log_err(f"Backend dependencies still incomplete after install: {', '.join(missing)}")
        raise SystemExit(1)

    log_ok(f"Backend Python packages installed and verified ({target_py}).")
    return target_py


# ---------------------------------------------------------------------------
# Frontend NPM Dependency Verification
# ---------------------------------------------------------------------------

def ensure_frontend_packages(*, non_interactive: bool, skip_install: bool) -> None:
    """Verify frontend/node_modules contains all declared dependencies and install if needed."""
    log_section("3/6 Checking Frontend Node.js Packages")
    pkg_json = json.loads((FRONTEND_DIR / "package.json").read_text(encoding="utf-8"))
    declared = {
        **pkg_json.get("dependencies", {}),
        **pkg_json.get("devDependencies", {}),
    }
    node_modules = FRONTEND_DIR / "node_modules"
    missing = [
        pkg for pkg in declared if not (node_modules / Path(*pkg.split("/")) / "package.json").is_file()
    ]

    if not missing:
        log_ok(f"All {len(declared)} frontend npm packages verified in {node_modules}.")
        return

    log_warn(f"Missing {len(missing)} frontend package(s): {', '.join(missing[:8])}")
    if skip_install:
        log_err("Missing frontend packages and --skip-install was passed.")
        raise SystemExit(1)

    if not prompt_yes_no(
        "Install missing frontend packages in frontend/ (npm ci / npm install)?",
        default=True,
        non_interactive=non_interactive,
    ):
        log_err("Cannot start frontend without node_modules.")
        raise SystemExit(1)

    npm_bin = shutil.which("npm") or "npm"
    use_ci = (FRONTEND_DIR / "package-lock.json").is_file()
    cmd = [npm_bin, "ci"] if use_ci else [npm_bin, "install"]
    log_info(f"Running {' '.join(cmd)} in {FRONTEND_DIR}...")
    res = subprocess.run(cmd, cwd=str(FRONTEND_DIR), check=False)
    if res.returncode != 0 and use_ci:
        log_warn("npm ci failed; falling back to npm install...")
        res = subprocess.run([npm_bin, "install"], cwd=str(FRONTEND_DIR), check=False)
    if res.returncode != 0:
        log_err("Frontend dependency installation failed.")
        raise SystemExit(res.returncode)

    still_missing = [
        pkg for pkg in declared if not (node_modules / Path(*pkg.split("/")) / "package.json").is_file()
    ]
    if still_missing:
        log_err(f"Frontend dependencies still missing after install: {', '.join(still_missing)}")
        raise SystemExit(1)
    log_ok("Frontend packages installed cleanly.")


# ---------------------------------------------------------------------------
# Interactive .env & Startup Configuration Wizard
# ---------------------------------------------------------------------------

def _validate_port(value: str) -> str | None:
    if not value.isdigit():
        return "Port must be numeric."
    port = int(value)
    if not (1 <= port <= 65535):
        return "Port must be between 1 and 65535."
    return None


def _validate_secret(value: str) -> str | None:
    if is_placeholder_secret(value):
        return "Secret must be at least 32 characters and must not contain placeholder words."
    return None


def _is_tcp_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def configure_environment_and_options(
    args: argparse.Namespace,
) -> tuple[dict[str, str], dict[str, Any]]:
    """Inspect existing `.env`, interactively prompt for settings/options, and write `.env`."""
    log_section("4/6 Environment (.env) & SQLite Configuration")

    defaults = parse_env_file(ENV_EXAMPLE_FILE)
    existing = parse_env_file(ENV_FILE)
    env_existed = ENV_FILE.is_file()

    merged: dict[str, str] = {**defaults, **existing}

    # Resolve defaults tailored for local SQLite execution
    sqlite_default = existing.get("SQLITE_DATABASE_PATH") or str(DEFAULT_SQLITE_DB)
    objects_default = existing.get("OBJECT_STORAGE_LOCAL_DIR") or ""
    if not objects_default or objects_default.startswith("/var/lib/cloudsentinel"):
        objects_default = str(DEFAULT_OBJECTS_DIR)

    needs_wizard = (
        args.reconfigure
        or not env_existed
        or is_placeholder_secret(merged.get("JWT_SECRET_KEY"))
        or is_placeholder_secret(merged.get("CREDENTIAL_ENCRYPTION_KEY"))
        or not merged.get("DATABASE_URL", "").startswith("sqlite")
    )

    if env_existed and not args.reconfigure and not args.non_interactive:
        if needs_wizard:
            log_warn("Existing .env requires SQLite settings or stronger cryptographic secrets.")
        else:
            log_ok(f"Existing .env loaded from {ENV_FILE}.")
            needs_wizard = prompt_yes_no(
                "Reconfigure .env / AI / SMTP / startup options?",
                default=False,
                non_interactive=False,
            )

    run_opts: dict[str, Any] = {
        "mode": args.mode or merged.get("FRONTEND_MODE") or "prod",
        "run_migrations": not args.skip_migrations,
        "reset_db": False,
        "start_celery_worker": False,
        "create_admin": False,
        "admin_email": "",
        "admin_name": "",
        "admin_org": "",
        "admin_password": "",
        "open_browser": False,
    }

    prev_backend_port = existing.get("BACKEND_PORT") or "8000"
    prev_frontend_port = existing.get("FRONTEND_PORT") or "3000"

    def _default_api_url(b_port: str) -> str:
        existing_api = existing.get("NEXT_PUBLIC_API_URL", "")
        if existing_api and b_port == prev_backend_port and not args.backend_port:
            return existing_api
        return f"http://localhost:{b_port}/api/v1"

    def _default_cors(f_port: str) -> str:
        existing_cors = existing.get("CORS_ORIGINS", "")
        if existing_cors and f_port == prev_frontend_port and not args.frontend_port:
            return existing_cors
        return f"http://localhost:{f_port},http://127.0.0.1:{f_port}"

    if needs_wizard and not args.non_interactive:
        log_info("Press Enter to accept any shown [default].")
        app_env = prompt_choice(
            "Application environment",
            ("development", "production"),
            merged.get("APP_ENV") if merged.get("APP_ENV") in ("development", "production") else "development",
        )
        bind_host = prompt_text("Bind host for services", default=merged.get("BACKEND_HOST") or "0.0.0.0")
        backend_port = str(args.backend_port or prompt_text(
            "Backend API port",
            default=merged.get("BACKEND_PORT") or "8000",
            validator=_validate_port,
        ))
        frontend_port = str(args.frontend_port or prompt_text(
            "Frontend UI port",
            default=merged.get("FRONTEND_PORT") or "3000",
            validator=_validate_port,
        ))
        run_opts["mode"] = args.mode or prompt_choice(
            "Frontend run mode ('prod' standalone or 'dev' hot-reload)",
            ("prod", "dev"),
            run_opts["mode"] if run_opts["mode"] in ("prod", "dev") else "prod",
        )
        sqlite_path_raw = prompt_text("SQLite database path", default=sqlite_default)
        objects_dir_raw = prompt_text("Local object storage directory", default=objects_default)

        # Secrets: keep valid existing keys cleanly or auto-generate cryptographically random ones
        if is_placeholder_secret(merged.get("JWT_SECRET_KEY")):
            if prompt_yes_no("Auto-generate a secure 64-char JWT_SECRET_KEY?", default=True):
                jwt_secret = secrets.token_hex(32)
            else:
                jwt_secret = prompt_text("Enter JWT_SECRET_KEY (>= 32 chars)", secret=True, validator=_validate_secret)
        else:
            if prompt_yes_no("Keep existing JWT_SECRET_KEY?", default=True):
                jwt_secret = merged["JWT_SECRET_KEY"]
            else:
                jwt_secret = prompt_text(
                    "Enter JWT_SECRET_KEY (>= 32 chars, Enter to auto-generate)",
                    default=secrets.token_hex(32),
                    secret=True,
                    validator=_validate_secret,
                )

        if is_placeholder_secret(merged.get("CREDENTIAL_ENCRYPTION_KEY")):
            if prompt_yes_no("Auto-generate a secure 64-char CREDENTIAL_ENCRYPTION_KEY?", default=True):
                enc_key = secrets.token_hex(32)
            else:
                enc_key = prompt_text("Enter CREDENTIAL_ENCRYPTION_KEY (>= 32 chars)", secret=True, validator=_validate_secret)
        else:
            if prompt_yes_no("Keep existing CREDENTIAL_ENCRYPTION_KEY (recommended if DB exists)?", default=True):
                enc_key = merged["CREDENTIAL_ENCRYPTION_KEY"]
            else:
                enc_key = prompt_text(
                    "Enter CREDENTIAL_ENCRYPTION_KEY (>= 32 chars, Enter to auto-generate)",
                    default=secrets.token_hex(32),
                    secret=True,
                    validator=_validate_secret,
                )

        next_api_url = prompt_text("Frontend NEXT_PUBLIC_API_URL", default=_default_api_url(backend_port))
        cors_origins = prompt_text("Allowed CORS_ORIGINS", default=_default_cors(frontend_port))

        # Optional Redis/Celery
        use_redis = prompt_yes_no(
            "Enable external Redis + Celery worker (leave 'n' for zero-dependency SQLite async tasks)?",
            default=False,
        )
        if use_redis:
            redis_url = prompt_text("REDIS_URL", default=merged.get("REDIS_URL") or "redis://localhost:6379/0")
            broker_url = prompt_text("CELERY_BROKER_URL", default=merged.get("CELERY_BROKER_URL") or "redis://localhost:6379/1")
            result_backend = prompt_text("CELERY_RESULT_BACKEND", default=merged.get("CELERY_RESULT_BACKEND") or "redis://localhost:6379/2")
            celery_eager = "false"
            run_opts["start_celery_worker"] = True
        else:
            redis_url = ""
            broker_url = merged.get("CELERY_BROKER_URL") or "redis://localhost:6379/1"
            result_backend = merged.get("CELERY_RESULT_BACKEND") or "redis://localhost:6379/2"
            celery_eager = "false"

        # Optional AI Investigation Provider
        ai_provider = prompt_choice(
            "AI investigation provider",
            ("deterministic", "openai", "anthropic", "ollama"),
            merged.get("AI_DEFAULT_PROVIDER") if merged.get("AI_DEFAULT_PROVIDER") in ("deterministic", "openai", "anthropic", "ollama") else "deterministic",
        )
        ai_api_key = merged.get("AI_API_KEY", "")
        ai_model = merged.get("AI_MODEL", "gpt-4o-mini" if ai_provider == "openai" else "")
        ai_base_url = merged.get("AI_BASE_URL", "")
        if ai_provider != "deterministic":
            if ai_provider in ("openai", "anthropic"):
                ai_api_key = prompt_text(f"{ai_provider.upper()} AI_API_KEY", default=ai_api_key, secret=True)
            default_model = {
                "openai": "gpt-4o-mini",
                "anthropic": "claude-3-5-sonnet-latest",
                "ollama": "llama3.1",
            }[ai_provider]
            ai_model = prompt_text("AI_MODEL", default=ai_model or default_model)
            if ai_provider == "ollama":
                ai_base_url = prompt_text("Ollama AI_BASE_URL", default=ai_base_url or "http://localhost:11434/v1")
            else:
                ai_base_url = prompt_text("Custom AI_BASE_URL (optional)", default=ai_base_url)

        # Optional SMTP Email Configuration
        smtp_host = merged.get("SMTP_HOST", "")
        smtp_port = merged.get("SMTP_PORT", "587")
        smtp_user = merged.get("SMTP_USERNAME", "")
        smtp_pass = merged.get("SMTP_PASSWORD", "")
        smtp_from = merged.get("SMTP_FROM_EMAIL", "security@cloudsentinel.local")
        smtp_tls = merged.get("SMTP_USE_TLS", "true")
        if prompt_yes_no("Configure SMTP email notifications?", default=bool(smtp_host)):
            smtp_host = prompt_text("SMTP_HOST", default=smtp_host)
            smtp_port = prompt_text("SMTP_PORT", default=smtp_port or "587", validator=_validate_port)
            smtp_user = prompt_text("SMTP_USERNAME", default=smtp_user)
            smtp_pass = prompt_text("SMTP_PASSWORD", default=smtp_pass, secret=True)
            smtp_from = prompt_text("SMTP_FROM_EMAIL", default=smtp_from or "security@cloudsentinel.local")
            smtp_tls = "true" if prompt_yes_no("Enable SMTP_USE_TLS?", default=smtp_tls.lower() == "true") else "false"

        log_level = prompt_choice("Backend LOG_LEVEL", ("info", "debug", "warning"), (merged.get("LOG_LEVEL") or "INFO").lower()).upper()
    else:
        app_env = merged.get("APP_ENV") if merged.get("APP_ENV") in ("development", "production") else "development"
        bind_host = str(args.host or merged.get("BACKEND_HOST") or "0.0.0.0")
        backend_port = str(args.backend_port or merged.get("BACKEND_PORT") or "8000")
        frontend_port = str(args.frontend_port or merged.get("FRONTEND_PORT") or "3000")
        sqlite_path_raw = sqlite_default
        objects_dir_raw = objects_default
        jwt_secret = merged["JWT_SECRET_KEY"] if not is_placeholder_secret(merged.get("JWT_SECRET_KEY")) else secrets.token_hex(32)
        enc_key = merged["CREDENTIAL_ENCRYPTION_KEY"] if not is_placeholder_secret(merged.get("CREDENTIAL_ENCRYPTION_KEY")) else secrets.token_hex(32)
        next_api_url = _default_api_url(backend_port)
        cors_origins = _default_cors(frontend_port)
        redis_url = "" if not (existing.get("REDIS_URL") and _is_tcp_open("127.0.0.1", 6379)) else existing["REDIS_URL"]
        broker_url = merged.get("CELERY_BROKER_URL") or "redis://localhost:6379/1"
        result_backend = merged.get("CELERY_RESULT_BACKEND") or "redis://localhost:6379/2"
        celery_eager = merged.get("CELERY_TASK_ALWAYS_EAGER") or "false"
        ai_provider = merged.get("AI_DEFAULT_PROVIDER") or "deterministic"
        ai_api_key = merged.get("AI_API_KEY") or ""
        ai_model = merged.get("AI_MODEL") or ""
        ai_base_url = merged.get("AI_BASE_URL") or ""
        smtp_host = merged.get("SMTP_HOST") or ""
        smtp_port = merged.get("SMTP_PORT") or "587"
        smtp_user = merged.get("SMTP_USERNAME") or ""
        smtp_pass = merged.get("SMTP_PASSWORD") or ""
        smtp_from = merged.get("SMTP_FROM_EMAIL") or "security@cloudsentinel.local"
        smtp_tls = merged.get("SMTP_USE_TLS") or "true"
        log_level = merged.get("LOG_LEVEL") or "INFO"

    # CLI flags always override ports/host/mode
    if args.host:
        bind_host = args.host
    if args.backend_port:
        backend_port = str(args.backend_port)
    if args.frontend_port:
        frontend_port = str(args.frontend_port)
    if args.mode:
        run_opts["mode"] = args.mode

    # Resolve SQLite DB & local storage relative paths to ROOT_DIR so backend/ and root see identical files
    sqlite_resolved = Path(sqlite_path_raw)
    if not sqlite_resolved.is_absolute():
        sqlite_resolved = (ROOT_DIR / sqlite_resolved).resolve()
    sqlite_resolved.parent.mkdir(parents=True, exist_ok=True)

    objects_resolved = Path(objects_dir_raw)
    if not objects_resolved.is_absolute():
        objects_resolved = (ROOT_DIR / objects_resolved).resolve()
    objects_resolved.mkdir(parents=True, exist_ok=True)

    final_env: dict[str, str] = {
        **merged,
        "APP_ENV": app_env,
        "APP_NAME": merged.get("APP_NAME") or "CloudSentinel",
        "DEBUG": "true" if app_env == "development" else "false",
        "API_V1_PREFIX": merged.get("API_V1_PREFIX") or "/api/v1",
        "BACKEND_HOST": bind_host,
        "BACKEND_PORT": backend_port,
        "FRONTEND_PORT": frontend_port,
        "FRONTEND_MODE": run_opts["mode"],
        "DATABASE_URL": f"sqlite+aiosqlite:///{sqlite_resolved}",
        "DATABASE_SYNC_URL": f"sqlite:///{sqlite_resolved}",
        "DB_FALLBACK_TO_SQLITE": "true",
        "SQLITE_DATABASE_PATH": str(sqlite_resolved),
        "DB_POOL_SIZE": merged.get("DB_POOL_SIZE") or "20",
        "DB_MAX_OVERFLOW": merged.get("DB_MAX_OVERFLOW") or "10",
        "REDIS_URL": redis_url,
        "CELERY_BROKER_URL": broker_url,
        "CELERY_RESULT_BACKEND": result_backend,
        "CELERY_TASK_ALWAYS_EAGER": celery_eager,
        "JWT_SECRET_KEY": jwt_secret,
        "JWT_ALGORITHM": merged.get("JWT_ALGORITHM") or "HS256",
        "ACCESS_TOKEN_EXPIRE_MINUTES": merged.get("ACCESS_TOKEN_EXPIRE_MINUTES") or "30",
        "REFRESH_TOKEN_EXPIRE_DAYS": merged.get("REFRESH_TOKEN_EXPIRE_DAYS") or "7",
        "CREDENTIAL_ENCRYPTION_KEY": enc_key,
        "CREDENTIAL_KEY_VERSION": merged.get("CREDENTIAL_KEY_VERSION") or "v1",
        "CORS_ORIGINS": cors_origins,
        "MAX_REQUEST_BYTES": merged.get("MAX_REQUEST_BYTES") or "2097152",
        "RATE_LIMIT_REQUESTS_PER_MINUTE": merged.get("RATE_LIMIT_REQUESTS_PER_MINUTE") or "120",
        "AUTH_RATE_LIMIT_PER_MINUTE": merged.get("AUTH_RATE_LIMIT_PER_MINUTE") or "20",
        "ENABLE_HSTS": merged.get("ENABLE_HSTS") or "false",
        "OBJECT_STORAGE_BACKEND": "local",
        "OBJECT_STORAGE_LOCAL_DIR": str(objects_resolved),
        "AI_DEFAULT_PROVIDER": ai_provider,
        "AI_API_KEY": ai_api_key,
        "AI_MODEL": ai_model,
        "AI_BASE_URL": ai_base_url,
        "SMTP_HOST": smtp_host,
        "SMTP_PORT": smtp_port,
        "SMTP_USERNAME": smtp_user,
        "SMTP_PASSWORD": smtp_pass,
        "SMTP_FROM_EMAIL": smtp_from,
        "SMTP_USE_TLS": smtp_tls,
        "LOG_LEVEL": log_level,
        "LOG_FORMAT": "text" if app_env == "development" else "json",
        "NEXT_PUBLIC_API_URL": next_api_url,
    }

    write_env_file(ENV_FILE, final_env)
    log_ok(f"Wrote SQLite configuration to {ENV_FILE} (mode 0600).")
    log_info(f"SQLite DB: {sqlite_resolved}")
    log_info(f"Object Store: {objects_resolved}")

    # Ask runtime operational actions when running interactively (not in --check-only)
    if not args.check_only and not args.non_interactive:
        if sqlite_resolved.exists() and sqlite_resolved.stat().st_size > 0:
            run_opts["reset_db"] = prompt_yes_no(
                f"Existing SQLite database found at {sqlite_resolved.name}. Reset database (delete & recreate)?",
                default=False,
            )
        if not args.skip_migrations:
            run_opts["run_migrations"] = prompt_yes_no("Run Alembic database migrations before launch?", default=True)
        if app_env == "development" and _db_has_no_users(sqlite_resolved if not run_opts["reset_db"] else None):
            if prompt_yes_no("Database has no users yet. Create an initial Organization & Admin user on startup?", default=False):
                run_opts["create_admin"] = True
                run_opts["admin_email"] = prompt_text(
                    "Admin email",
                    default="admin@cloudsentinel.io",
                    validator=lambda e: (
                        "Enter a valid email address with a non-.local domain (e.g. admin@cloudsentinel.io)."
                        if ("@" not in e or "." not in e.split("@", 1)[-1] or e.lower().endswith(".local"))
                        else None
                    ),
                )
                run_opts["admin_name"] = prompt_text("Admin full name", default="Security Owner")
                run_opts["admin_org"] = prompt_text("Organization name", default="CloudSentinel Org")
                run_opts["admin_password"] = prompt_text(
                    "Admin password (>= 10 chars)",
                    secret=True,
                    validator=lambda p: "Password must be at least 10 characters." if len(p) < 10 else None,
                )
        if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or platform.system() in ("Darwin", "Windows"):
            run_opts["open_browser"] = prompt_yes_no("Open CloudSentinel Web UI in default browser once healthy?", default=False)

    return final_env, run_opts


def _db_has_no_users(db_path: Path | None) -> bool:
    if db_path is None or not db_path.is_file() or db_path.stat().st_size == 0:
        return True
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        if cur.fetchone() is None:
            conn.close()
            return True
        cur.execute("SELECT COUNT(*) FROM users")
        count = cur.fetchone()[0]
        conn.close()
        return count == 0
    except Exception:
        return True


# ---------------------------------------------------------------------------
# Database Migrations & Frontend Standalone Build Prep
# ---------------------------------------------------------------------------

def prepare_database(
    backend_py: Path,
    child_env: dict[str, str],
    run_opts: dict[str, Any],
) -> None:
    """Reset SQLite DB if requested and execute Alembic migrations."""
    log_section("5/6 Preparing SQLite Database & Migrations")
    sqlite_path = Path(child_env["SQLITE_DATABASE_PATH"])
    if run_opts.get("reset_db"):
        for suffix in ("", "-wal", "-shm"):
            target = Path(f"{sqlite_path}{suffix}")
            if target.exists():
                target.unlink()
        log_warn(f"Deleted previous SQLite database at {sqlite_path}.")

    if not run_opts.get("run_migrations", True):
        log_warn("Skipping Alembic migrations as requested.")
        return

    log_info("Running alembic upgrade head against SQLite...")
    res = subprocess.run(
        [str(backend_py), "-m", "alembic", "upgrade", "head"],
        cwd=str(BACKEND_DIR),
        env=child_env,
        check=False,
    )
    if res.returncode != 0:
        log_err("Alembic migration failed.")
        raise SystemExit(res.returncode)
    log_ok(f"SQLite schema migrated cleanly ({sqlite_path}).")


def _newest_frontend_source_mtime() -> float:
    newest = 0.0
    for watch_dir in (FRONTEND_DIR / "src",):
        if watch_dir.exists():
            for p in watch_dir.rglob("*"):
                if p.is_file():
                    newest = max(newest, p.stat().st_mtime)
    for f in ("package.json", "next.config.ts", "tailwind.config.ts"):
        fp = FRONTEND_DIR / f
        if fp.is_file():
            newest = max(newest, fp.stat().st_mtime)
    return newest


def prepare_frontend_build(
    child_env: dict[str, str],
    *,
    mode: str,
    force_rebuild: bool,
) -> None:
    """Build Next.js standalone bundle when missing/stale and sync static assets."""
    if mode != "prod":
        log_info("Frontend configured for hot-reload dev mode (skipping production build).")
        return

    standalone_server = FRONTEND_DIR / ".next" / "standalone" / "server.js"
    static_src = FRONTEND_DIR / ".next" / "static"
    api_url = child_env["NEXT_PUBLIC_API_URL"]

    need_build = force_rebuild or not standalone_server.is_file() or not static_src.is_dir()
    if not need_build and BUILD_META_FILE.is_file():
        try:
            meta = json.loads(BUILD_META_FILE.read_text(encoding="utf-8"))
            if meta.get("next_public_api_url") != api_url:
                log_info("NEXT_PUBLIC_API_URL changed; rebuilding frontend bundle...")
                need_build = True
            elif _newest_frontend_source_mtime() > float(meta.get("built_at", 0)):
                log_info("Frontend source files updated; rebuilding frontend bundle...")
                need_build = True
        except Exception:
            need_build = True
    elif not need_build and not BUILD_META_FILE.is_file():
        # Existing build wasn't stamped with NEXT_PUBLIC_API_URL; verify URL & source freshness
        if api_url != "http://localhost:8000/api/v1" or standalone_server.stat().st_mtime < _newest_frontend_source_mtime():
            need_build = True

    if need_build:
        npm_bin = shutil.which("npm") or "npm"
        log_info(f"Building Next.js frontend (NEXT_PUBLIC_API_URL={api_url})...")
        res = subprocess.run(
            [npm_bin, "run", "build"],
            cwd=str(FRONTEND_DIR),
            env=child_env,
            check=False,
        )
        if res.returncode != 0:
            log_err("Frontend production build failed.")
            raise SystemExit(res.returncode)
    if need_build or not BUILD_META_FILE.is_file():
        BUILD_META_FILE.write_text(
            json.dumps({"next_public_api_url": api_url, "built_at": time.time()}),
            encoding="utf-8",
        )

    # Next.js output: "standalone" requires .next/static & public copied alongside standalone/server.js
    static_dst = FRONTEND_DIR / ".next" / "standalone" / ".next" / "static"
    static_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(static_src, static_dst, dirs_exist_ok=True)

    public_src = FRONTEND_DIR / "public"
    if public_src.is_dir():
        shutil.copytree(public_src, FRONTEND_DIR / ".next" / "standalone" / "public", dirs_exist_ok=True)

    log_ok("Frontend production standalone bundle & static assets verified.")


# ---------------------------------------------------------------------------
# Process Supervision, Readiness Checks & Bootstrap Admin
# ---------------------------------------------------------------------------

def _wait_for_http(
    url: str,
    proc: subprocess.Popen[str],
    name: str,
    timeout_s: float = 45.0,
) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited prematurely with status code {proc.returncode}.")
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    raw = resp.read().decode("utf-8", errors="replace")
                    try:
                        return json.loads(raw)
                    except Exception:
                        return None
        except Exception:
            time.sleep(0.4)
    raise TimeoutError(f"Timed out waiting {timeout_s}s for {name} at {url}.")


def _http_json(url: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(body)
        except Exception:
            return exc.code, {"detail": body}


def _bootstrap_admin(backend_port: str, run_opts: dict[str, Any]) -> None:
    if not run_opts.get("create_admin"):
        return
    base = f"http://127.0.0.1:{backend_port}/api/v1"
    status, body = _http_json(
        f"{base}/auth/register",
        {
            "email": run_opts["admin_email"],
            "password": run_opts["admin_password"],
            "full_name": run_opts["admin_name"],
            "organization_name": run_opts["admin_org"],
        },
    )
    if status != 201:
        log_warn(f"Admin registration skipped/failed (HTTP {status}): {body.get('detail', body)}")
        return
    token = body.get("verification_token_preview")
    if token:
        v_status, _ = _http_json(f"{base}/auth/verify-email", {"token": token})
        if v_status == 200:
            log_ok(f"Created & verified admin user '{run_opts['admin_email']}' in org '{run_opts['admin_org']}'.")
            return
    log_ok(f"Registered initial admin user '{run_opts['admin_email']}' (verify email to finish activation).")


def _stream_output(proc: subprocess.Popen[str], prefix: str, color: str) -> None:
    assert proc.stdout is not None
    tag = _c(color, f"[{prefix}]")
    try:
        for line in proc.stdout:
            sys.stdout.write(f"{tag} {line}")
            sys.stdout.flush()
    except Exception:
        pass


def _terminate_procs(procs: list[tuple[str, subprocess.Popen[str]]]) -> None:
    for name, proc in reversed(procs):
        if proc.poll() is not None:
            continue
        log_info(f"Stopping {name} (PID {proc.pid})...")
        try:
            if os.name != "nt":
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            else:
                proc.terminate()
        except Exception:
            pass
    deadline = time.monotonic() + 8.0
    for _, proc in procs:
        remaining = max(0.2, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            try:
                if os.name != "nt":
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                else:
                    proc.kill()
            except Exception:
                pass


def launch_and_supervise(
    backend_py: Path,
    env_cfg: dict[str, str],
    run_opts: dict[str, Any],
) -> int:
    """Start backend, optional Celery worker, and frontend services and monitor until shutdown."""
    log_section("6/6 Starting CloudSentinel (SQLite Edition)")

    bind_host = env_cfg["BACKEND_HOST"]
    backend_port = int(env_cfg["BACKEND_PORT"])
    frontend_port = int(env_cfg["FRONTEND_PORT"])

    # Verify ports are free before launching
    for svc_name, port in (("Backend API", backend_port), ("Frontend UI", frontend_port)):
        if _is_tcp_open("127.0.0.1", port, timeout=0.3):
            log_err(
                f"{svc_name} port {port} is already in use on 127.0.0.1. "
                f"Free port {port} or pass a different port via --backend-port / --frontend-port."
            )
            return 1

    child_env = os.environ.copy()
    child_env.update(env_cfg)
    child_env["PYTHONPATH"] = str(BACKEND_DIR)

    prepare_database(backend_py, child_env, run_opts)
    prepare_frontend_build(
        child_env,
        mode=run_opts["mode"],
        force_rebuild=run_opts.get("rebuild", False),
    )

    procs: list[tuple[str, subprocess.Popen[str]]] = []
    threads: list[threading.Thread] = []
    shutting_down = False

    def _handle_sig(_signum: int, _frame: Any) -> None:
        nonlocal shutting_down
        shutting_down = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "bufsize": 1,
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    try:
        # 1. Start FastAPI backend
        uvicorn_cmd = [
            str(backend_py),
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            bind_host,
            "--port",
            str(backend_port),
        ]
        if run_opts["mode"] == "dev":
            uvicorn_cmd.append("--reload")

        log_info(f"Launching FastAPI backend on {bind_host}:{backend_port}...")
        be_proc = subprocess.Popen(uvicorn_cmd, cwd=str(BACKEND_DIR), env=child_env, **popen_kwargs)
        procs.append(("backend", be_proc))
        t_be = threading.Thread(target=_stream_output, args=(be_proc, "backend", "36"), daemon=True)
        t_be.start()
        threads.append(t_be)

        ready_payload = _wait_for_http(f"http://127.0.0.1:{backend_port}/ready", be_proc, "backend", timeout_s=45.0)
        dialect = (ready_payload or {}).get("dialect", "unknown")
        log_ok(f"Backend API ready (dialect={dialect}) at http://localhost:{backend_port}")

        _bootstrap_admin(str(backend_port), run_opts)

        # 2. Start optional Celery worker if Redis is explicitly enabled & reachable
        if run_opts.get("start_celery_worker") and env_cfg.get("REDIS_URL"):
            log_info("Launching Celery worker...")
            worker_cmd = [
                str(backend_py),
                "-m",
                "celery",
                "-A",
                "app.workers.celery_app",
                "worker",
                "--loglevel=info",
                "-Q",
                "default,scans,notifications,reports",
            ]
            wk_proc = subprocess.Popen(worker_cmd, cwd=str(BACKEND_DIR), env=child_env, **popen_kwargs)
            procs.append(("worker", wk_proc))
            t_wk = threading.Thread(target=_stream_output, args=(wk_proc, "worker", "35"), daemon=True)
            t_wk.start()
            threads.append(t_wk)

        # 3. Start Next.js Frontend
        fe_env = child_env.copy()
        fe_env["PORT"] = str(frontend_port)
        fe_env["HOSTNAME"] = bind_host
        fe_env["NEXT_TELEMETRY_DISABLED"] = "1"

        if run_opts["mode"] == "prod":
            node_bin = shutil.which("node") or "node"
            fe_env["NODE_ENV"] = "production"
            fe_cmd = [node_bin, ".next/standalone/server.js"]
            log_info(f"Launching Next.js standalone server on {bind_host}:{frontend_port}...")
        else:
            npm_bin = shutil.which("npm") or "npm"
            fe_cmd = [npm_bin, "run", "dev", "--", "--hostname", bind_host, "--port", str(frontend_port)]
            log_info(f"Launching Next.js dev server on {bind_host}:{frontend_port}...")

        fe_proc = subprocess.Popen(fe_cmd, cwd=str(FRONTEND_DIR), env=fe_env, **popen_kwargs)
        procs.append(("frontend", fe_proc))
        t_fe = threading.Thread(target=_stream_output, args=(fe_proc, "frontend", "32"), daemon=True)
        t_fe.start()
        threads.append(t_fe)

        _wait_for_http(f"http://127.0.0.1:{frontend_port}/login", fe_proc, "frontend", timeout_s=60.0)
        log_ok(f"Frontend UI ready at http://localhost:{frontend_port}")

        print(
            f"\n{_c('32;1', '=' * 72)}\n"
            f"{_c('32;1', '  CloudSentinel SQLite Stack is Running!')}\n"
            f"{_c('32;1', '=' * 72)}\n"
            f"  Web Dashboard : http://localhost:{frontend_port}\n"
            f"  Backend API   : http://localhost:{backend_port}{env_cfg.get('API_V1_PREFIX', '/api/v1')}\n"
            f"  OpenAPI Docs  : http://localhost:{backend_port}{env_cfg.get('API_V1_PREFIX', '/api/v1')}/docs\n"
            f"  Readiness     : http://localhost:{backend_port}/ready (dialect={dialect})\n"
            f"  SQLite File   : {env_cfg['SQLITE_DATABASE_PATH']}\n"
            f"  Object Store  : {env_cfg['OBJECT_STORAGE_LOCAL_DIR']}\n"
            f"  AI Provider   : {env_cfg['AI_DEFAULT_PROVIDER']}\n"
            f"  Press Ctrl+C to stop all services cleanly.\n"
            f"{_c('32;1', '=' * 72)}\n"
        )

        if run_opts.get("open_browser"):
            webbrowser.open(f"http://localhost:{frontend_port}")

        # Supervise running processes
        while not shutting_down:
            for name, proc in procs:
                rc = proc.poll()
                if rc is not None:
                    log_err(f"Service '{name}' stopped unexpectedly with exit code {rc}.")
                    return rc or 1
            time.sleep(0.5)

        log_info("Shutdown signal received.")
        return 0
    except Exception as exc:
        log_err(f"Startup failed: {exc}")
        return 1
    finally:
        _terminate_procs(procs)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check system requirements/packages, configure .env interactively for SQLite, and start CloudSentinel."
    )
    parser.add_argument("--yes", "--non-interactive", dest="non_interactive", action="store_true", help="Accept defaults without interactive prompts.")
    parser.add_argument("--reconfigure", action="store_true", help="Force interactive .env setup even when .env already exists.")
    parser.add_argument("--mode", choices=("prod", "dev"), default=None, help="Frontend runtime mode (prod=standalone, dev=next dev).")
    parser.add_argument("--rebuild", action="store_true", help="Force Next.js production rebuild before launch.")
    parser.add_argument("--skip-install", action="store_true", help="Do not auto-install missing dependencies.")
    parser.add_argument("--skip-migrations", action="store_true", help="Skip running alembic upgrade head.")
    parser.add_argument("--host", default=None, help="Bind host override (default: 0.0.0.0).")
    parser.add_argument("--backend-port", type=int, default=None, help="Backend API port override (default: 8000).")
    parser.add_argument("--frontend-port", type=int, default=None, help="Frontend UI port override (default: 3000).")
    parser.add_argument("--check-only", action="store_true", help="Run all system/package/.env checks and exit without starting servers.")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    print(_c("36;1", "\nCloudSentinel SQLite Launcher & Environment Bootstrapper"))

    base_python = check_system_and_files(
        non_interactive=args.non_interactive,
        skip_install=args.skip_install,
    )
    backend_py = ensure_backend_packages(
        base_python,
        non_interactive=args.non_interactive,
        skip_install=args.skip_install,
    )
    ensure_frontend_packages(
        non_interactive=args.non_interactive,
        skip_install=args.skip_install,
    )
    env_cfg, run_opts = configure_environment_and_options(args)
    run_opts["rebuild"] = args.rebuild

    if args.check_only:
        log_section("Check-Only Complete")
        log_ok("System requirements, dependencies, and .env SQLite configuration are valid.")
        return 0

    return launch_and_supervise(backend_py, env_cfg, run_opts)


if __name__ == "__main__":
    raise SystemExit(main())
