# dast-tool

CLI for running DAST scans using the ZAP (Zed Attack Proxy) engine.

## Features

- **Multiple scan modes** — `baseline` (passive, fast), `full` (active, thorough), and `api` (OpenAPI spec-driven). Choose based on your coverage vs. time trade-off.
- **Authenticated scanning** — inject session cookies, bearer tokens, or custom headers into every request so the scanner reaches protected pages that an unauthenticated crawl would miss.
- **SARIF 2.1.0 reports** — findings are saved in the industry-standard format supported by GitHub Security tab, Azure DevOps, and VS Code. No conversion needed to see results in Code scanning alerts.
- **Reference links per vulnerability** — each finding in the report includes authoritative reference URLs (PortSwigger Web Security Academy, OWASP Top 10 2025, OWASP Cheat Sheets) mapped by vulnerability class. The primary reference is set as `helpUri` on the SARIF rule; the full list appears under `properties.references`, giving reviewers and pentesters direct links to understand and remediate each finding.
- **Pipeline failure by severity** — exit with code `1` when findings at or above a given severity exist (`--fail-on high`), making it straightforward to gate deployments in CI/CD.
- **Collapsing findings by rule** — configuration issues like missing security headers affect every URL on a site. `--collapse` merges them into a single finding with all affected URLs listed, cutting noise in the report.
- **Filtering by minimum severity** — exclude low-signal findings from both the terminal output and the saved report with `--min-severity`, so the report stays focused on what matters.
- **Affected URL detail** — by default each finding shows a URL count. Add `--detail-url` to print the full list of affected URLs per finding directly in the terminal.
- **Verbose mode** — `--verbose` surfaces engine startup progress, the engine log path, and confirmation that auth rules were loaded by the scanner.
- **Self-contained binary** — the ZAP engine and all required plugins are embedded in the binary. No Docker, no separate installation, no extra files needed at runtime.
- **Tech detection** — the scanner fingerprints the target before scanning (Apache, Nginx, PHP, Java, ASP.NET, etc.) and reports detected technologies alongside findings.
- **False positive suppression** — place a `.dast-ignore` file (YAML or JSON) in your project to suppress known false positives by rule ID or CVE ID. Suppressed findings are excluded from the report and don't count toward `--fail-on` thresholds.
- **GitHub Actions Step Summary** — when running in GitHub Actions, the tool automatically writes a Markdown summary (target, technologies, severity breakdown, findings table) to the job panel via `$GITHUB_STEP_SUMMARY`. No extra pipeline steps needed — results are visible inline without downloading the SARIF file.
- **Server CVE lookup** — when a server version is detected (e.g. `Apache/2.4.66`), the tool cross-references it against a built-in database of known CVEs with public exploits or critical CVSS scores. Matching CVEs are injected as findings in the report with severity, description, solution, and NVD reference links — no external service or internet connection required at scan time.
- **IDOR detection** — `--check-idor` probes numeric GET parameters discovered during the scan (e.g. `?userId=100`, `?account=800003`, `?perfil=42`) by requesting neighboring IDs (±1) with your auth credentials. If the server returns a valid 200 response with different content, it is reported as a high-severity IDOR candidate. Requires `--auth-bearer` or `--auth-cookie` to avoid false positives on public endpoints.

## Requirements

- Go 1.22+
- JDK 11+ (`java` in PATH, or configured via `JAVA_HOME`)

## Build

The ZAP engine is **embedded** in the binary. Assets are included in the project under `scanner/assets/`.

```bash
make build
```

Platform-specific targets:

```bash
make build-linux
make build-windows
```

The binary is placed in `dist/dast-tool` with the engine already embedded — no additional files needed.

### Without Make

```bash
go build -trimpath -buildvcs=false -o dist/dast-tool ./scanner
```

## Running a Scan

The engine is embedded in the binary — no extra flags are needed for it.

```bash
# Baseline mode (passive, faster)
./dist/dast-tool --url "https://pentest-ground.com:4280" --mode baseline --fail-on medium --collapse --min-severity low --verbose

# Full mode (active, more thorough)
./dist/dast-tool --url "http://altoro.testfire.net" --mode full

# API mode with OpenAPI spec
./dist/dast-tool --url "https://pentest-ground.com:4280" --mode api --openapi ./spec.yaml
```

### Output Report

The report is saved as **SARIF 2.1.0** (`.sarif`) next to the binary with a timestamp:

```
dist/report-20260503-225941.sarif
```

Specify a custom output path with `--output`:

```bash
./dist/dast-tool --url "https://target.com" --output /tmp/my-report.sarif
```

#### SARIF format

SARIF (Static Analysis Results Interchange Format) is an ISO standard supported by GitHub, Azure DevOps, and VS Code. Uploading the `.sarif` file as a CI artifact makes findings appear automatically in **Security → Code scanning alerts** in GitHub, with severity filtering, grouping by rule, and direct links to the affected URLs.

SARIF severity mapping:

| Finding severity | SARIF level |
|---|---|
| `critical`, `high` | `error` |
| `medium` | `warning` |
| `low` | `note` |
| `informational` | `none` |

### Pipeline Failure by Severity

Use `--fail-on` to exit with code `1` if findings at or above the given severity exist. Ideal for CI/CD pipelines.

```bash
# Fail if there are medium, high, or critical findings
./dist/dast-tool --url "https://target.com" --mode baseline --fail-on medium
```

Behavior by threshold:

| `--fail-on` | Fails on |
|---|---|
| `low` | low, medium, high, critical |
| `medium` | medium, high, critical |
| `high` | high, critical |
| `critical` | critical |

Example output when it fails:

```
[2026-05-03 17:14:53] Summary — Critical: 0 | High: 0 | Medium: 32 | Low: 54 | Info: 18
[2026-05-03 17:14:53] Scan complete.
[2026-05-03 17:14:53] FAILED: 32 medium finding(s) found (--fail-on medium)
```

### Collapsing Findings by Rule

Configuration vulnerabilities like missing security headers (Anti-clickjacking, CSP, X-Content-Type-Options) are fixed once at the server level and apply to all URLs. Without `--collapse` they appear repeated for each scanned URL.

Use `--collapse` to group findings with the same `ruleId` into a single entry with all affected URLs under `affectedUrls`:

```bash
./dist/dast-tool --url "https://target.com" --mode baseline --collapse
```

Without `--collapse` (default):
```json
{ "ruleId": "DAST-010", "title": "Missing Anti-clickjacking Header", "target": "https://target.com/login" }
{ "ruleId": "DAST-010", "title": "Missing Anti-clickjacking Header", "target": "https://target.com/dashboard" }
{ "ruleId": "DAST-010", "title": "Missing Anti-clickjacking Header", "target": "https://target.com/profile" }
```

With `--collapse`:
```json
{
  "ruleId": "DAST-010",
  "title": "Missing Anti-clickjacking Header",
  "target": "https://target.com/login",
  "affectedUrls": [
    "https://target.com/login",
    "https://target.com/dashboard",
    "https://target.com/profile"
  ]
}
```

### Filtering by Minimum Severity

Use `--min-severity` to exclude findings below a given severity level from both the terminal output and the saved report.

```bash
# hide informational (default — same as not passing the flag)
./dist/dast-tool --url "https://target.com" --mode baseline

# hide informational + low
./dist/dast-tool --url "https://target.com" --mode baseline --min-severity medium

# show only high and critical
./dist/dast-tool --url "https://target.com" --mode baseline --min-severity high
```

Severity order: `informational` < `low` < `medium` < `high` < `critical`

### Server CVE Lookup

When the scanner detects a versioned server banner (e.g. `Apache/2.4.66`, `nginx/1.18.0`, `Tomcat/9.0.30`), it cross-references that version against a built-in static database of CVEs with public exploits or critical CVSS scores. Matching CVEs are added directly as findings in the report — no internet connection required at scan time.

The lookup runs in two passes:
1. **Initial request** — the version in the `Server:` header of the first response to the target URL.
2. **ZAP findings** — version strings found in the evidence of ZAP's "Server Leaks Version Information" findings, which cover all servers discovered during crawling, not just the entry point.

Example — scanning `http://webdesktop.ufg.edu.sv` with `Apache/2.4.66` detected:

```
[2026-05-26 11:14:31] Detected technologies: Apache/2.4.66, PHP
...
[2026-05-26 11:14:55] Server CVEs identified: 3 (based on detected version)
[2026-05-26 11:14:55] Summary — Critical: 0 | High: 1 | Medium: 4 | Low: 8 | Info: 0 | Total: 13

  Findings:
  [high]       Apache HTTP Server 2.4.66 HTTP/2 Double Free and Possible RCE (CVE-2026-23918) 1 URL(s)
  [medium]     Apache HTTP Server mod_rewrite Privilege Escalation via ap_expr (CVE-2026-24072) 1 URL(s)
  [medium]     Apache HTTP Server mod_auth_digest Timing Attack (CVE-2026-33006) 1 URL(s)
  [medium]     Missing Anti-clickjacking Header                        1 URL(s)
  [medium]     Content Security Policy (CSP) Header Not Set            3 URL(s)
  ...
```

Each CVE finding includes the CVE ID, severity, description, recommended fix, and direct links to NVD and the vendor advisory in the SARIF report.

**Covered products:** Apache HTTP Server, Apache Tomcat, nginx, IIS. The database focuses on CVEs with public exploits or CVSS ≥ 7.0 to avoid noise.

### IDOR Detection

Use `--check-idor` to probe numeric GET parameters discovered during the scan for Insecure Direct Object Reference vulnerabilities. The check runs after the main scan and uses your auth credentials, so it only tests protected resources.

```bash
./dist/dast-tool --url "https://target.com" --mode baseline \
  --auth-cookie "JSESSIONID=CF6B9F2779E5EED5CB03DC6068393416" \
  --check-idor
```

For each URL with a suspicious numeric parameter, the tool:
1. Sends the original request (with auth) and records the response.
2. Replaces the parameter value with `id+1` and `id-1`.
3. If the modified request also returns `200` with a different but similarly-sized body, it reports a high-severity IDOR candidate.

**Detected parameter patterns (English + Spanish):**

| Category | Parameters |
|---|---|
| User | `userId`, `user_id`, `user`, `uid`, `usuario`, `id_usuario` |
| Account | `accountId`, `account`, `listAccounts`, `cuenta`, `id_cuenta` |
| Profile | `profileId`, `profile`, `perfil`, `id_perfil` |
| Order | `orderId`, `order`, `pedido`, `id_pedido` |
| Document | `documentId`, `doc_id`, `documento`, `id_documento` |
| Generic | `id`, `recordId`, `itemId`, `objectId`, `customerId`, `ticketId`, `invoiceId` |

**Requirements:**
- Requires `--auth-bearer` or `--auth-cookie` — if neither is set the check is skipped with a log message.
- GET requests only.
- Works with `--mode baseline` and `--mode full`.

Example output when an IDOR is found:

```
[11:14:58] Running IDOR probe on 125 URL(s)...
[11:14:59] IDOR candidates identified: 1

  Findings:
  [high]       Possible IDOR — parameter "userId" exposes object by ID   1 URL(s)
```

The finding includes the original URL, the probed URL, the parameter name, and direct links to the PortSwigger and OWASP IDOR resources.

> **Note:** IDOR detection is heuristic. A `200` response with similar body size is a strong signal but not a guarantee. Always verify findings manually before reporting them.

### Showing Affected URLs per Finding

By default each finding shows only the count of affected URLs. Use `--detail-url` to print the full list of URLs below each finding.

```bash
./dist/dast-tool --url "https://target.com" --mode baseline --collapse --detail-url
```

Example output:

```
  Findings:
  [medium]     Missing Anti-clickjacking Header                        3 URL(s)
               https://target.com/login
               https://target.com/admin
               https://target.com/dashboard
  [low]        X-Content-Type-Options Header Missing                   5 URL(s)
               https://target.com/
               https://target.com/login
               ...
```

![Scan output](assets/scan.png)

> Tip: combine with `--collapse` so each rule appears once with all its URLs grouped.

### False Positive Suppression

Create a `.dast-ignore` file in YAML (recommended — supports inline comments) or JSON to suppress findings you've already reviewed and accepted as false positives or mitigated by other controls.

```yaml
# .dast-ignore
ignore:
  - ruleId: "10021"           # X-Content-Type-Options managed by CDN
  - ruleId: "10020"           # Clickjacking header set at load balancer level
  - ruleId: "CVE-2026-33006"  # mod_auth_digest timing attack — mitigated by WAF
```

JSON format is also accepted:

```json
{
  "ignore": [
    { "ruleId": "10021", "reason": "Managed by CDN" },
    { "ruleId": "CVE-2026-33006", "reason": "Mitigated by WAF" }
  ]
}
```

The file is loaded before the scan starts. If the file does not exist, the tool runs normally without errors.

Use `--ignore-file` to point to a file in a different location:

```bash
./dist/dast-tool --url "https://target.com" --mode baseline --ignore-file ./config/ignore.yaml
```

When rules are suppressed, the tool logs it explicitly so the CI output stays auditable:

```
[11:14:30] Ignore rules active (3): 10021, 10020, CVE-2026-33006
...
[11:14:55] Suppressed 3 finding(s) via ignore rules — not included in report or fail-on check
```

Suppressed findings are excluded from the SARIF report, the terminal output, the `--fail-on` check, and the GitHub Actions summary — they are invisible to the pipeline, which is the intended behavior for accepted risks.

### Authenticated Scanning

Use auth flags to inject credentials into every request. The scanner uses the ZAP Replacer add-on to inject the configured headers before the spider or active scan begins, so authenticated pages are discovered and tested just like public ones.

#### Bearer token

```bash
./dist/dast-tool --url "https://api.example.com" --mode baseline \
  --auth-bearer "eyJhbGciOiJSUzI1NiJ9..."
```

Injects `Authorization: Bearer <token>` into every request.

#### Session cookie

```bash
./dist/dast-tool --url "https://target.com" --mode full \
  --auth-cookie "JSESSIONID=CF6B9F2779E5EED5CB03DC6068393416"
```

Multiple cookies can be passed by repeating the flag — they are joined with `; ` into a single `Cookie` header:

```bash
./dist/dast-tool --url "https://target.com" --mode baseline \
  --auth-cookie "session=abc123" \
  --auth-cookie "csrf=xyz789"
```

#### Custom headers

Use `--auth-header` for any header not covered by the other flags (API keys, tenant IDs, etc.):

```bash
./dist/dast-tool --url "https://target.com" --mode baseline \
  --auth-header "X-API-Key: my-secret-key" \
  --auth-header "X-Tenant-ID: acme"
```

#### Combining flags

All auth flags can be combined:

```bash
./dist/dast-tool --url "https://target.com" --mode full \
  --auth-bearer "eyJhbGci..." \
  --auth-cookie "XSRF-TOKEN=abc" \
  --auth-header "X-Tenant-ID: acme"
```

#### Verifying auth is active

Run with `--verbose` to confirm the engine loaded the auth rules:

```
[16:46:07] Engine ready (log: /tmp/zap-engine-783734056/engine.log)
[16:46:07] Auth rules active (2): Authorization, Cookie
```

If auth was configured but the line shows `rules configured but could not be confirmed`, check `dist/logs/dast-tool.log` for details.

![Authenticated scan output](assets/auth-scan.png)

> Auth credentials are never printed — only the header names are shown.

#### Using auth in a CI/CD pipeline

Store credentials as secrets and pass them at runtime:

```yaml
- name: Run authenticated DAST scan
  run: |
    ./dist/dast-tool \
      --url "${{ env.TARGET_URL }}" \
      --mode baseline \
      --auth-cookie "JSESSIONID=${{ secrets.SESSION_COOKIE }}" \
      --fail-on high
```

### Verbose Mode

By default the output is clean. Use `--verbose` (or `-v`) to show engine startup details: startup progress, wait messages, and the engine log path.

```bash
# clean output (default)
./dist/dast-tool --url "http://altoro.testfire.net" --mode baseline

# with engine startup details
./dist/dast-tool --url "http://altoro.testfire.net" --mode baseline --verbose
```

Example verbose output:

```
[23:09:16] Starting engine...
[23:09:26] Waiting for engine to start... (10s)
[23:09:36] Waiting for engine to start... (20s)
[23:09:40] Engine ready (log: /tmp/zap-engine-3518394916/engine.log)
```

### Available Flags

| Flag | Default | Description |
|---|---|---|
| `--url`, `-u` | (required) | Target URL |
| `--mode` | `baseline` | Scan mode: `baseline`, `full`, `api` |
| `--openapi` | | Path or URL to OpenAPI spec (required with `--mode api`) |
| `--output` | `dist/report-<timestamp>.sarif` | Output file path |
| `--fail-on` | | Fail the pipeline if findings exist at or above this severity |
| `--min-severity` | `informational` | Exclude findings below this severity from output and report |
| `--collapse` | `false` | Group findings by rule, merging all affected URLs |
| `--detail-url` | `false` | Show affected URLs for each finding in the terminal output |
| `--verbose`, `-v` | `false` | Show engine startup details and auth confirmation |
| `--ignore-file` | `.dast-ignore` | Path to YAML/JSON file with rule IDs to suppress |
| `--check-idor` | `false` | Probe numeric GET parameters for IDOR (requires `--auth-bearer` or `--auth-cookie`) |
| `--timeout` | `30m` | Maximum scan duration |
| `--auth-bearer` | | Bearer token — injects `Authorization: Bearer <token>` |
| `--auth-cookie` | | Cookie as `NAME=VALUE` (repeatable) |
| `--auth-header` | | Custom header as `Name: Value` (repeatable) |

## Using in a CI/CD Pipeline

The binary writes the report to disk — saving it as an artifact is configured in the pipeline.

### Option 0 — GitHub Actions Step Summary (automatic)

When the tool detects the `GITHUB_STEP_SUMMARY` environment variable (set automatically by GitHub Actions), it writes a Markdown summary directly to the job panel — no extra steps, no artifact download needed.

The summary includes the target, mode, duration, detected technologies, and a collapsible findings table per severity level:

```
## DAST Scan Report

| Target       | http://webdesktop.ufg.edu.sv |
| Mode         | baseline                     |
| Duration     | 24s                          |
| Technologies | Apache/2.4.66, PHP           |

### Summary
| 🔴 Critical | 🟠 High | 🟡 Medium | 🔵 Low | ℹ️ Info | Total |
|:-----------:|:-------:|:---------:|:------:|:-------:|:-----:|
|      0      |    1    |     4     |   8    |    0    |  13   |

### Findings
▶ 🟠 High (1)
  Apache HTTP Server 2.4.66 HTTP/2 Double Free and Possible RCE (CVE-2026-23918)

▶ 🟡 Medium (4)
  Apache HTTP Server mod_rewrite Privilege Escalation via ap_expr (CVE-2026-24072)
  Apache HTTP Server mod_auth_digest Timing Attack (CVE-2026-33006)
  Missing Anti-clickjacking Header
  Content Security Policy (CSP) Header Not Set
  ...
```

This happens automatically — no pipeline changes required. Every run shows its results inline in the Actions tab.

### Option 1 — downloadable artifact

```yaml
- name: Run DAST scan
  run: ./dist/dast-tool --url "${{ env.TARGET_URL }}" --mode baseline --fail-on medium

- name: Upload SARIF artifact
  uses: actions/upload-artifact@v4
  if: always()   # upload even if the scan fails due to --fail-on
  with:
    name: dast-sarif
    path: dist/report-*.sarif
```

### Option 2 — GitHub Security tab (Code scanning alerts)

```yaml
- name: Run DAST scan
  run: ./dist/dast-tool --url "${{ env.TARGET_URL }}" --mode baseline --fail-on medium

- name: Upload SARIF to GitHub Security
  uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: dist/report-*.sarif
```

Option 2 gets the most out of the SARIF format — findings appear in **Security → Code scanning alerts** with severity filters, no download needed.

> `if: always()` is important in both cases: if the scan exits with code `1` due to `--fail-on`, the step fails but the artifact is still uploaded.

## Running Tests

Unit tests cover pure-logic functions across both modules (CVE lookup, severity filtering, finding manipulation, false positive suppression, ZAP report parsing, and more).

```bash
make test
```

This runs all tests in both modules (`dast-analysis` and `scanner`) with the race detector enabled.

To run a specific package:

```bash
cd dast-analysis && go test ./cve/...
cd dast-analysis && go test ./result/...
cd scanner       && go test ./command/...
```

To run a single test by name:

```bash
cd scanner && go test ./command/... -run TestCollapseByRule
```

## Clean

```bash
make clean   # removes dist/
```
