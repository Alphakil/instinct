# 🛡️ Instinct — Security Gut Check

> Trust your instinct. Audit everything you install from the internet.

Instinct is a lightweight, local security scanner for npm packages, Python packages, executables, browser extensions, and git repos. It catches trojans, malware, obfuscation, credential theft, telemetry, and suspicious install hooks — before they catch you.

## What It Catches

| Threat | Severity |
|--------|----------|
| Install hooks (preinstall/postinstall) | 🔴 HIGH |
| Outbound network calls / data exfiltration | 🔴 HIGH |
| Credential/wallet/key theft patterns | 🔴 HIGH |
| Obfuscated code (hex, base64, marshal) | 🔴 HIGH |
| Typosquatting (name similar to popular pkgs) | 🔴 HIGH |
| Telemetry / tracking / analytics | 🟡 MEDIUM |
| Suspicious environment variable access | 🟡 MEDIUM |
| Unexpected binary files in packages | 🟡 MEDIUM |
| Git URL dependencies | 🟡 MEDIUM |
| Missing repository field | 🔵 LOW |

## Quick Start

### Scan an npm package
```bash
python scripts/npm_audit.py <package-name-or-path>
```

### Scan a Python (pip) package
```bash
python scripts/pip_audit.py <package-name-or-path>
```

### Manual audit (executables, extensions, repos)
See [references/checklist.md](references/checklist.md)

## Example Output

```
============================================================
  INSTINCT Security Audit
  Package: @tobilu/qmd@2.0.1
  Path: C:\...\node_modules\@tobilu\qmd
============================================================

[1/6] Checking install hooks...
[2/6] Checking dependencies...
[3/6] Scanning source code patterns...
[4/6] Checking for binary files...
[5/6] Checking package metadata...
[6/6] Checking npm registry...
  Publisher: tobilu <tobi@lutke.com>
  Maintainers: ['tobilu <tobi@lutke.com>']

VERDICT: CLEAN ✅
No suspicious patterns detected.
```

## Verdicts

- **CLEAN ✅** — No suspicious patterns found
- **CAUTION ⚠️** — Medium findings, review recommended  
- **SUSPICIOUS ❌** — HIGH findings detected, do NOT use without manual review

## How It Works

Instinct is deliberately paranoid. It scans for patterns that *could* be malicious and reports everything. You (or your AI agent) interpret the results in context:

- A web framework making HTTP calls → expected, not malicious
- A markdown parser making HTTP calls → suspicious
- A CLI tool using `child_process` → probably fine
- A color library using `child_process` → red flag

The scanner finds patterns. You make the judgment call.

## Requirements

- Python 3.10+
- `npm` CLI (for npm registry lookups)
- `pip` (for pip metadata lookups)

No external dependencies. No API keys. Everything runs locally.

## Also an OpenClaw Skill

Instinct works as a standalone tool, but it's also an [OpenClaw](https://openclaw.ai) skill. Install it and your AI agent will automatically audit packages when you install them:

```
skills/instinct/
├── SKILL.md          — Skill trigger + instructions
├── scripts/
│   ├── npm_audit.py  — npm package scanner
│   └── pip_audit.py  — pip package scanner
└── references/
    └── checklist.md  — Manual audit checklist
```

## License

MIT
