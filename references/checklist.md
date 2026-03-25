# Instinct Security Audit Checklist

## Universal Checks (All Software)

### 1. Install-Time Execution
- **npm**: `preinstall`, `postinstall`, `install` scripts in package.json
- **pip**: Code execution in `setup.py` (subprocess, os.system, eval, exec, network calls)
- **Binaries**: Installer runs hidden scripts, modifies PATH, adds startup entries
- **Verdict**: Any install hook that runs arbitrary code = HIGH risk

### 2. Source Code Patterns

| Category | What to Look For | Severity |
|----------|-----------------|----------|
| Network exfiltration | fetch/axios/requests calls to external URLs | HIGH |
| Code execution | eval(), exec(), new Function(), vm.runIn* | HIGH |
| Obfuscation | Hex strings, long base64, marshal.loads, ROT13 | HIGH |
| Credential theft | Reading .env, .ssh, .aws, wallets, private keys | HIGH |
| Env var access | process.env / os.environ (non-standard vars) | MEDIUM |
| Telemetry | Analytics, tracking, phone-home, Sentry, Mixpanel | MEDIUM |
| Binary files | .exe, .dll, .so, .bat, .cmd, .ps1 in package | MEDIUM |
| Persistence | Crontab, scheduled tasks, registry, autorun | MEDIUM |

### 3. Metadata & Provenance
- **Author**: Known/verified publisher? Matches GitHub profile?
- **Repository**: Linked? Can you verify source matches published code?
- **Age**: When was it first published? Very new + popular = suspicious
- **Typosquatting**: Name similar to popular package? (e.g., `lod-ash` vs `lodash`)
- **Download count**: Very low downloads for something claiming popularity = red flag
- **Maintainers**: Single anonymous maintainer = higher risk

### 4. Dependency Chain
- How many transitive dependencies? (fewer = better)
- Any deps pointing to git URLs instead of registry?
- Any deprecated or unmaintained deps?

## Platform-Specific

### npm Packages
- Run `scripts/npm_audit.py <package-name-or-path>`
- Check `npm view <pkg> --json` for publisher, timestamps, maintainers
- Look at `node_modules/<pkg>/dist/` for minified code hiding patterns

### Python Packages (pip)
- Run `scripts/pip_audit.py <package-name-or-path>`
- Check `pip show <pkg>` for metadata
- Inspect `setup.py` manually for any code that runs at install time
- Check PyPI page for project links, GitHub stars, issue activity

### Executables / Installers (.exe, .msi, .dmg)
- Check digital signature (right-click → Properties → Digital Signatures on Windows)
- Verify hash against official source
- Run in sandbox/VM if uncertain
- Check VirusTotal: upload hash or file to virustotal.com
- Monitor with Process Monitor (procmon) for unexpected behavior

### Browser Extensions
- Check permissions requested (tabs, webRequest, cookies = high risk)
- Review source if available (most Chrome extensions are readable)
- Check Chrome Web Store reviews and developer profile
- Look for obfuscated code in background scripts

### Git Repos (cloned from internet)
- Review any Makefile, build scripts, or CI configs
- Check for hidden files (.github/workflows that run on clone)
- Look for pre-commit hooks in .git/hooks/
- Scan for hardcoded credentials or tokens

## When to Escalate
- Any HIGH finding → do NOT use until manually reviewed
- Package with no source repo → treat with extra suspicion
- Install hooks + network calls = almost certainly malicious
- Obfuscated code in a package that shouldn't need it = red flag
