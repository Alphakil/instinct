#!/usr/bin/env python3
"""
Instinct - npm package security audit
Analyzes an npm package for trojans, malware, and suspicious behavior.
Usage: python npm_audit.py <package-name-or-path>
"""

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


def find_package_dir(target: str) -> Path | None:
    """Resolve a package name or path to its directory."""
    p = Path(target)
    if p.is_dir() and (p / "package.json").exists():
        return p

    # Try npm root locations
    for base in [
        Path(os.environ.get("APPDATA", "")) / "npm" / "node_modules",
        Path.home() / "node_modules",
        Path.cwd() / "node_modules",
    ]:
        candidate = base / target
        if candidate.is_dir() and (candidate / "package.json").exists():
            return candidate
        # Try scoped package
        if "/" in target:
            candidate = base / target
            if candidate.is_dir() and (candidate / "package.json").exists():
                return candidate

    return None


def load_pkg(pkg_dir: Path) -> dict:
    return json.loads((pkg_dir / "package.json").read_text(encoding="utf-8"))


def check_install_hooks(pkg: dict) -> list[dict]:
    """Check for install lifecycle hooks - #1 malware vector."""
    findings = []
    dangerous = ["preinstall", "postinstall", "install", "preuninstall", "postuninstall"]
    scripts = pkg.get("scripts", {})
    for hook in dangerous:
        if hook in scripts:
            findings.append({
                "severity": "HIGH",
                "category": "install-hooks",
                "detail": f"{hook}: {scripts[hook]}",
            })
    return findings


def check_suspicious_deps(pkg: dict) -> list[dict]:
    """Flag known suspicious dependency patterns."""
    findings = []
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    suspicious_names = ["eval5", "node-hide-console-window", "discord.js-selfbot", "steal-"]
    for name in deps:
        for s in suspicious_names:
            if s in name.lower():
                findings.append({
                    "severity": "HIGH",
                    "category": "suspicious-dep",
                    "detail": f"Suspicious dependency: {name}",
                })
    # Check for GitHub URL deps (can change without version bump)
    for name, ver in deps.items():
        if "github.com" in str(ver) or "git+" in str(ver):
            findings.append({
                "severity": "MEDIUM",
                "category": "git-dep",
                "detail": f"{name} points to git URL: {ver}",
            })
    return findings


def scan_source_patterns(pkg_dir: Path) -> list[dict]:
    """Scan JS/TS source for dangerous patterns."""
    findings = []

    patterns = {
        "network-exfil": [
            (r'fetch\(["\']https?://', "Outbound HTTP fetch call"),
            (r'axios\.(get|post|put)', "Axios HTTP call"),
            (r'require\(["\']https?["\']', "HTTP/HTTPS module import"),
            (r'XMLHttpRequest', "XMLHttpRequest usage"),
        ],
        "code-execution": [
            (r'\beval\s*\(', "eval() call"),
            (r'new\s+Function\s*\(', "new Function() constructor"),
            (r'vm\.runIn', "VM code execution"),
        ],
        "env-stealing": [
            (r'process\.env\b(?!\.NO_COLOR)(?!\.XDG_)(?!\.HOME)(?!\.PATH)(?!\.NODE_ENV)(?!\.TERM)(?!\.SHELL)',
             "process.env access (non-standard)"),
        ],
        "crypto-wallet": [
            (r'(private[_-]?key|mnemonic|seed[_-]?phrase|keystore)', "Crypto key/wallet reference"),
            (r'(0x[a-fA-F0-9]{40})', "Ethereum address literal"),
        ],
        "file-exfil": [
            (r'readFileSync\s*\(\s*["\']/(etc|home|Users)', "Reading sensitive system paths"),
            (r'\.ssh[/\\]', "SSH directory access"),
            (r'\.aws[/\\]', "AWS credentials access"),
        ],
        "obfuscation": [
            (r'\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}', "Hex-encoded strings (possible obfuscation)"),
            (r'Buffer\.from\(["\'][A-Za-z0-9+/=]{50,}', "Long base64 decode (possible obfuscation)"),
            (r'atob\(["\'][A-Za-z0-9+/=]{50,}', "Long base64 decode (possible obfuscation)"),
        ],
        "telemetry": [
            (r'(telemetry|analytics|tracking|phone.?home|beacon|sentry|amplitude|mixpanel|segment\.io)',
             "Telemetry/analytics"),
        ],
    }

    js_files = list(pkg_dir.rglob("*.js")) + list(pkg_dir.rglob("*.ts")) + list(pkg_dir.rglob("*.mjs"))
    # Skip node_modules inside the package
    js_files = [f for f in js_files if "node_modules" not in str(f.relative_to(pkg_dir))]

    for fpath in js_files:
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        rel = str(fpath.relative_to(pkg_dir))
        for category, pats in patterns.items():
            for regex, desc in pats:
                matches = list(re.finditer(regex, content, re.IGNORECASE))
                if matches:
                    # Get line numbers for first few matches
                    lines = content[:matches[0].start()].count("\n") + 1
                    severity = "HIGH" if category in ("network-exfil", "code-execution", "crypto-wallet", "obfuscation") else "MEDIUM"
                    findings.append({
                        "severity": severity,
                        "category": category,
                        "detail": f"{desc} in {rel}:L{lines} ({len(matches)} occurrence(s))",
                    })
    return findings


def check_binary_files(pkg_dir: Path) -> list[dict]:
    """Check for unexpected binary/executable files."""
    findings = []
    suspicious_exts = {".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".ps1", ".sh", ".bin"}
    for f in pkg_dir.rglob("*"):
        if f.is_file() and f.suffix.lower() in suspicious_exts:
            rel = str(f.relative_to(pkg_dir))
            if "node_modules" in rel:
                continue
            findings.append({
                "severity": "MEDIUM",
                "category": "binary-file",
                "detail": f"Executable/binary file: {rel} ({f.stat().st_size} bytes)",
            })
    return findings


def check_npm_metadata(pkg: dict) -> list[dict]:
    """Check package metadata for red flags."""
    findings = []
    name = pkg.get("name", "")

    # Typosquatting check - very short or looks like a popular package
    popular = ["express", "lodash", "react", "axios", "chalk", "commander", "debug", "request"]
    for p in popular:
        if name != p and (name.replace("-", "") == p or name.replace("_", "") == p):
            findings.append({
                "severity": "HIGH",
                "category": "typosquat",
                "detail": f"Name '{name}' suspiciously similar to popular package '{p}'",
            })

    # No repository
    if not pkg.get("repository"):
        findings.append({
            "severity": "LOW",
            "category": "no-repo",
            "detail": "No repository field — can't verify source",
        })

    return findings


def get_npm_info(pkg_name: str) -> dict | None:
    """Fetch npm registry info."""
    try:
        result = subprocess.run(
            ["npm", "view", pkg_name, "--json"],
            capture_output=True, text=True, timeout=15, shell=True
        )
        if result.returncode == 0:
            return json.loads(result.stdout)
    except Exception:
        pass
    return None


def main():
    if len(sys.argv) < 2:
        print("Usage: python npm_audit.py <package-name-or-path>")
        sys.exit(1)

    target = sys.argv[1]
    pkg_dir = find_package_dir(target)

    if not pkg_dir:
        print(f"ERROR: Could not find package '{target}'")
        print("Provide a package name (installed in npm global) or a path to the package directory.")
        sys.exit(1)

    pkg = load_pkg(pkg_dir)
    pkg_name = pkg.get("name", "unknown")
    pkg_version = pkg.get("version", "?")

    print(f"{'='*60}")
    print(f"  INSTINCT Security Audit")
    print(f"  Package: {pkg_name}@{pkg_version}")
    print(f"  Path: {pkg_dir}")
    print(f"{'='*60}")
    print()

    # Gather all findings
    all_findings = []

    print("[1/6] Checking install hooks...")
    all_findings.extend(check_install_hooks(pkg))

    print("[2/6] Checking dependencies...")
    all_findings.extend(check_suspicious_deps(pkg))

    print("[3/6] Scanning source code patterns...")
    all_findings.extend(scan_source_patterns(pkg_dir))

    print("[4/6] Checking for binary files...")
    all_findings.extend(check_binary_files(pkg_dir))

    print("[5/6] Checking package metadata...")
    all_findings.extend(check_npm_metadata(pkg))

    print("[6/6] Checking npm registry...")
    npm_info = get_npm_info(pkg_name)
    if npm_info:
        publisher = npm_info.get("_npmUser", "unknown")
        maintainers = npm_info.get("maintainers", [])
        print(f"  Publisher: {publisher}")
        print(f"  Maintainers: {maintainers}")
        # Check publish age
        time_info = npm_info.get("time", {})
        created = time_info.get("created", "unknown")
        modified = time_info.get("modified", "unknown")
        print(f"  Created: {created}")
        print(f"  Modified: {modified}")
    else:
        print("  Could not fetch npm registry info (offline or private package)")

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

    # Summary
    print()
    print(f"Summary: {len(high)} high, {len(medium)} medium, {len(low)} low findings")
    print(f"Dependencies: {len(pkg.get('dependencies', {}))} runtime, {len(pkg.get('devDependencies', {}))} dev")

    # Return exit code
    sys.exit(1 if high else 0)


if __name__ == "__main__":
    main()
