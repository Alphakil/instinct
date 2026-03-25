#!/usr/bin/env python3
"""
Instinct - pip/Python package security audit
Analyzes a Python package for trojans, malware, and suspicious behavior.
Usage: python pip_audit.py <package-name-or-path>
"""

import importlib.metadata
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# Fix Windows console encoding
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def find_package_dir(target: str) -> tuple[Path | None, dict]:
    """Resolve a Python package to its installed location."""
    p = Path(target)
    if p.is_dir():
        # Check for setup.py or pyproject.toml
        if any((p / f).exists() for f in ["setup.py", "pyproject.toml", "setup.cfg"]):
            return p, {}

    # Try importlib.metadata
    try:
        dist = importlib.metadata.distribution(target)
        meta = {
            "name": dist.metadata["Name"],
            "version": dist.metadata["Version"],
            "author": dist.metadata.get("Author", "unknown"),
            "author_email": dist.metadata.get("Author-email", "unknown"),
            "home_page": dist.metadata.get("Home-page", "unknown"),
            "summary": dist.metadata.get("Summary", ""),
            "license": dist.metadata.get("License", "unknown"),
        }
        # Get package location from dist-info path
        dist_info_path = Path(dist._path)
        site_packages = dist_info_path.parent
        # Try the normalized package name as directory
        pkg_name_normalized = meta["name"].replace("-", "_").lower()
        candidates = [
            site_packages / pkg_name_normalized,
            site_packages / meta["name"],
            site_packages / meta["name"].lower(),
            site_packages / meta["name"].replace("-", "_"),
        ]
        for candidate in candidates:
            if candidate.is_dir() and (candidate / "__init__.py").exists():
                return candidate, meta
        # Fallback: use the site-packages dir itself
        return site_packages, meta
    except importlib.metadata.PackageNotFoundError:
        pass

    return None, {}


def scan_setup_files(pkg_dir: Path) -> list[dict]:
    """Check setup.py/setup.cfg for suspicious install-time code."""
    findings = []
    setup_py = pkg_dir / "setup.py"
    if setup_py.exists():
        content = setup_py.read_text(encoding="utf-8", errors="ignore")
        dangerous_patterns = [
            (r'subprocess\.(call|run|Popen|check_output)', "subprocess execution in setup.py"),
            (r'os\.system\s*\(', "os.system() in setup.py"),
            (r'urllib\.request|requests\.(get|post)', "Network call in setup.py"),
            (r'\beval\s*\(', "eval() in setup.py"),
            (r'\bexec\s*\(', "exec() in setup.py"),
            (r'__import__\s*\(', "Dynamic import in setup.py"),
        ]
        for regex, desc in dangerous_patterns:
            if re.search(regex, content):
                findings.append({
                    "severity": "HIGH",
                    "category": "setup-execution",
                    "detail": desc,
                })
    return findings


def scan_python_source(pkg_dir: Path) -> list[dict]:
    """Scan Python source for dangerous patterns."""
    findings = []

    patterns = {
        "network-exfil": [
            (r'requests\.(get|post|put|delete)\s*\(["\']https?://', "Outbound HTTP request"),
            (r'urllib\.request\.urlopen', "urllib network call"),
            (r'socket\.connect', "Raw socket connection"),
            (r'httpx\.(get|post|put)', "httpx HTTP call"),
        ],
        "code-execution": [
            (r'\beval\s*\(', "eval() call"),
            (r'\bexec\s*\(', "exec() call"),
            (r'__import__\s*\(', "Dynamic __import__"),
            (r'compile\s*\(.*exec', "compile() with exec"),
        ],
        "env-stealing": [
            (r'os\.environ\b', "os.environ access"),
            (r'os\.getenv\s*\(["\'](?!HOME|PATH|TERM|SHELL|USER|LANG|LC_)', "os.getenv (non-standard env var)"),
        ],
        "crypto-wallet": [
            (r'(private[_-]?key|mnemonic|seed[_-]?phrase|keystore)', "Crypto key/wallet reference"),
            (r'(0x[a-fA-F0-9]{40})', "Ethereum address literal"),
        ],
        "file-exfil": [
            (r'open\s*\(["\']/(etc|home|Users)', "Reading sensitive system paths"),
            (r'\.ssh[/\\]', "SSH directory access"),
            (r'\.aws[/\\]', "AWS credentials access"),
            (r'\.gnupg', "GPG directory access"),
        ],
        "obfuscation": [
            (r'\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}', "Hex-encoded strings"),
            (r'base64\.b64decode\s*\(["\'][A-Za-z0-9+/=]{50,}', "Long base64 decode"),
            (r'codecs\.decode\s*\(["\'].*rot_13', "ROT13 obfuscation"),
            (r'marshal\.loads', "marshal.loads (bytecode execution)"),
        ],
        "persistence": [
            (r'(crontab|schtasks|startup|autorun|registry)', "Persistence mechanism reference"),
            (r'winreg\b', "Windows registry access"),
        ],
        "telemetry": [
            (r'(telemetry|analytics|tracking|phone.?home|sentry|amplitude|mixpanel)',
             "Telemetry/analytics"),
        ],
    }

    py_files = list(pkg_dir.rglob("*.py"))
    py_files = [f for f in py_files if "node_modules" not in str(f) and "__pycache__" not in str(f)]

    for fpath in py_files[:200]:  # Cap to avoid huge packages
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        try:
            rel = str(fpath.relative_to(pkg_dir))
        except ValueError:
            rel = str(fpath)

        for category, pats in patterns.items():
            for regex, desc in pats:
                matches = list(re.finditer(regex, content, re.IGNORECASE))
                if matches:
                    lines = content[:matches[0].start()].count("\n") + 1
                    severity = "HIGH" if category in ("network-exfil", "code-execution", "crypto-wallet", "obfuscation", "setup-execution") else "MEDIUM"
                    findings.append({
                        "severity": severity,
                        "category": category,
                        "detail": f"{desc} in {rel}:L{lines} ({len(matches)} match(es))",
                    })
    return findings


def check_binary_files(pkg_dir: Path) -> list[dict]:
    """Check for unexpected binary/executable files."""
    findings = []
    suspicious_exts = {".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".ps1", ".bin", ".pyd"}
    for f in list(pkg_dir.rglob("*"))[:500]:
        if f.is_file() and f.suffix.lower() in suspicious_exts:
            try:
                rel = str(f.relative_to(pkg_dir))
            except ValueError:
                rel = str(f)
            # .pyd and .so are normal for compiled extensions
            if f.suffix.lower() in (".pyd", ".so", ".dylib"):
                severity = "LOW"
            else:
                severity = "MEDIUM"
            findings.append({
                "severity": severity,
                "category": "binary-file",
                "detail": f"Binary/executable: {rel} ({f.stat().st_size} bytes)",
            })
    return findings


def check_pypi_info(pkg_name: str) -> dict | None:
    """Fetch PyPI info."""
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "show", pkg_name],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            info = {}
            for line in result.stdout.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    info[k.strip()] = v.strip()
            return info
    except Exception:
        pass
    return None


def main():
    if len(sys.argv) < 2:
        print("Usage: python pip_audit.py <package-name-or-path>")
        sys.exit(1)

    target = sys.argv[1]
    pkg_dir, meta = find_package_dir(target)

    if not pkg_dir:
        print(f"ERROR: Could not find package '{target}'")
        print("Provide an installed package name or a path to the package directory.")
        sys.exit(1)

    pkg_name = meta.get("name", target)
    pkg_version = meta.get("version", "?")

    print(f"{'='*60}")
    print(f"  INSTINCT Security Audit (Python)")
    print(f"  Package: {pkg_name}@{pkg_version}")
    print(f"  Path: {pkg_dir}")
    print(f"{'='*60}")
    print()

    if meta:
        print(f"  Author: {meta.get('author', '?')} <{meta.get('author_email', '?')}>")
        print(f"  Home: {meta.get('home_page', '?')}")
        print(f"  License: {meta.get('license', '?')}")
        print()

    all_findings = []

    print("[1/5] Checking setup.py for install-time execution...")
    all_findings.extend(scan_setup_files(pkg_dir))

    print("[2/5] Scanning Python source patterns...")
    all_findings.extend(scan_python_source(pkg_dir))

    print("[3/5] Checking for binary files...")
    all_findings.extend(check_binary_files(pkg_dir))

    print("[4/5] Checking pip metadata...")
    pip_info = check_pypi_info(pkg_name)
    if pip_info:
        print(f"  Location: {pip_info.get('Location', '?')}")
        print(f"  Requires: {pip_info.get('Requires', 'none')}")
        print(f"  Required-by: {pip_info.get('Required-by', 'none')}")

    print("[5/5] Cross-checking known malicious packages...")
    # Placeholder for future integration with safety DB
    print("  (Manual review — no known-malware DB integrated yet)")

    print()

    # Report
    high = [f for f in all_findings if f["severity"] == "HIGH"]
    medium = [f for f in all_findings if f["severity"] == "MEDIUM"]
    low = [f for f in all_findings if f["severity"] == "LOW"]

    if not all_findings:
        print("VERDICT: CLEAN ✅")
        print("No suspicious patterns detected.")
    else:
        if high:
            print(f"🚨 HIGH severity: {len(high)}")
            for f in high:
                print(f"  [{f['category']}] {f['detail']}")
        if medium:
            print(f"⚠️  MEDIUM severity: {len(medium)}")
            for f in medium:
                print(f"  [{f['category']}] {f['detail']}")
        if low:
            print(f"ℹ️  LOW severity: {len(low)}")
            for f in low:
                print(f"  [{f['category']}] {f['detail']}")

        print()
        if high:
            print("VERDICT: SUSPICIOUS ❌ — Review HIGH findings before trusting this package.")
        elif medium:
            print("VERDICT: CAUTION ⚠️ — Medium findings detected, review recommended.")
        else:
            print("VERDICT: LIKELY CLEAN ✅ — Only minor notes.")

    print()
    print(f"Summary: {len(high)} high, {len(medium)} medium, {len(low)} low findings")
    sys.exit(1 if high else 0)


if __name__ == "__main__":
    main()
