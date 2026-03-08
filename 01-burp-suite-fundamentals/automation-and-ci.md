# Automation and CI

> **OWASP Mapping:** Tooling — supports multiple WSTG categories
> **Detection Risk:** Medium to High (automated scans generate consistent traffic patterns)
> **Impact Risk:** N/A

---

## Strategic Overview

Automating Burp Suite integrates security testing into development workflows, enabling continuous assessment rather than periodic point-in-time testing. Burp Suite Professional supports headless operation via CLI and REST API, while Burp Suite Enterprise provides a purpose-built platform for CI/CD integration. BChecks and Bambdas extend automation capabilities with custom scan logic and filtering.

The shift-left security approach requires DAST (Dynamic Application Security Testing) tools in CI/CD pipelines. Burp Suite fills this role by scanning deployed applications automatically after each build, catching vulnerabilities before they reach production. This complements SAST tools by finding runtime vulnerabilities that static analysis cannot detect.

## Technical Deep-Dive

### Burp Suite Professional CLI (Headless Mode)

Burp Suite Professional can run scans from the command line without the GUI.

**Basic headless scan:**
```bash
java -jar burpsuite_pro.jar --project-file=project.burp \
  --config-file=scan-config.json \
  --unpause-spider-and-scanner
```

**Command-line flags:**
- `--project-file=FILE` — use specified project file (creates if not exists)
- `--config-file=FILE` — load scan configuration from JSON
- `--unpause-spider-and-scanner` — start scanning immediately
- `--disable-extensions` — skip extension loading for faster startup
- `--diagnostics` — run diagnostic checks

**Headless scan with REST API control (recommended approach):**
```bash
# Start Burp in headless mode with REST API enabled
java -jar -Xmx4g burpsuite_pro.jar \
  --config-file=rest-api-config.json \
  --disable-extensions \
  2>&1 &

# REST API config enables the API on a specific port
# Then use the REST API to start and monitor scans
```

**Limitations of CLI mode:**
- Requires a valid license (Pro or Enterprise)
- GUI-dependent features may not function in headless mode
- Extension compatibility varies in headless mode
- Session handling macros should be configured in the project file beforehand

### REST API Overview

Burp Suite Professional includes a REST API for programmatic control.

**Enabling the REST API:**
- Settings > Suite > REST API
- Configure the API listener address and port (default: `127.0.0.1:1337`)
- Set API key for authentication
- Enable/disable specific API endpoints

**API configuration via config file:**
```json
{
  "project_options": {
    "misc": {
      "api": {
        "enabled": true,
        "listen_mode": "loopback_only",
        "port": 1337,
        "api_key": "YOUR_API_KEY"
      }
    }
  }
}
```

**Core API endpoints:**

| Endpoint | Method | Purpose |
|---|---|---|
| `/v0.1/scan` | POST | Start a new scan |
| `/v0.1/scan/{task_id}` | GET | Get scan status and results |
| `/v0.1/scan/{task_id}` | DELETE | Cancel a scan |
| `/v0.1/knowledge_base/issue_definitions` | GET | List all issue types |
| `/v0.1/scan/{task_id}/report` | GET | Download scan report |

### Starting Scans via REST API

**Start a crawl-and-audit scan:**
```bash
curl -X POST "http://127.0.0.1:1337/v0.1/scan" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -d '{
    "urls": ["https://target.example.com"],
    "scan_configurations": [
      {"type": "NamedConfiguration", "name": "Crawl and Audit - Balanced"}
    ]
  }'
```

**Response:**
```json
{
  "task_id": "1234567890"
}
```

**Start a scan with custom configuration:**
```bash
curl -X POST "http://127.0.0.1:1337/v0.1/scan" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -d '{
    "urls": ["https://target.example.com/api/v1"],
    "scan_configurations": [
      {
        "type": "CustomConfiguration",
        "name": "API Audit",
        "scan_configuration_fragment": "{\"scanner\":{\"audit_optimization\":{\"consolidate_insertion_points\":true}}}"
      }
    ],
    "scope": {
      "include": [{"rule": "https://target.example.com/api/"}],
      "exclude": [{"rule": "https://target.example.com/api/admin"}]
    }
  }'
```

**Authenticated scanning via API:**
- Pre-configure session handling rules and macros in the project file
- Or pass credentials in the scan configuration
- Application login sequences must be recorded beforehand for complex auth flows

### Retrieving Scan Results Programmatically

**Check scan status:**
```bash
curl "http://127.0.0.1:1337/v0.1/scan/1234567890" \
  -H "Authorization: Bearer YOUR_API_KEY"
```

**Response fields:**
```json
{
  "task_id": "1234567890",
  "status": "succeeded",
  "issue_events": [
    {
      "type": "issue_found",
      "issue": {
        "name": "SQL injection",
        "origin": "https://target.example.com",
        "path": "/api/search",
        "severity": "high",
        "confidence": "certain",
        "type_index": 1049088
      }
    }
  ],
  "audit_items": [],
  "crawl_metrics": {
    "total_requests_made": 1523,
    "unique_locations_visited": 87
  }
}
```

**Polling for completion:**
```python
import requests
import time

API_URL = "http://127.0.0.1:1337/v0.1"
API_KEY = "YOUR_API_KEY"
headers = {"Authorization": f"Bearer {API_KEY}"}

# Start scan
resp = requests.post(f"{API_URL}/scan", headers=headers, json={
    "urls": ["https://target.example.com"]
})
task_id = resp.json()["task_id"]

# Poll for completion
while True:
    status = requests.get(f"{API_URL}/scan/{task_id}",
                         headers=headers).json()
    if status["status"] in ("succeeded", "failed"):
        break
    print(f"Scan status: {status['status']}")
    time.sleep(30)

# Process results
high_issues = [e["issue"] for e in status.get("issue_events", [])
               if e["issue"]["severity"] == "high"]
print(f"Found {len(high_issues)} high-severity issues")
```

**Downloading reports:**
```bash
curl "http://127.0.0.1:1337/v0.1/scan/1234567890/report?report_type=HTML" \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -o scan_report.html
```

### Enterprise Edition Features

Burp Suite Enterprise is purpose-built for organizational-scale automated scanning.

**Key capabilities:**
- Web-based management console for non-technical users
- Scheduled recurring scans with configuration persistence
- Multi-user access with role-based permissions
- Built-in CI/CD integrations (Jenkins, GitLab, GitHub Actions, Azure DevOps)
- Agent-based architecture for scanning internal applications
- Centralized reporting and trend tracking
- Scan orchestration across multiple scanning agents
- GraphQL API for programmatic control

**Enterprise vs Professional for automation:**

| Feature | Professional | Enterprise |
|---|---|---|
| Headless scanning | CLI + REST API | Native |
| CI/CD integration | Manual scripting | Built-in plugins |
| Multi-user | No | Yes |
| Scan scheduling | No | Yes |
| Centralized reporting | No | Yes |
| Internal scanning | Direct | Agent-based |
| Cost | Per-user license | Per-application license |

### CI/CD Integration Patterns

#### Jenkins Integration

**Using Professional (scripted):**
```groovy
pipeline {
    agent any
    stages {
        stage('Deploy') {
            steps {
                // Deploy application to test environment
                sh 'deploy-to-staging.sh'
            }
        }
        stage('DAST Scan') {
            steps {
                script {
                    // Start Burp scan via REST API
                    def scanId = sh(script: """
                        curl -s -X POST http://burp-server:1337/v0.1/scan \
                          -H 'Content-Type: application/json' \
                          -H 'Authorization: Bearer \${BURP_API_KEY}' \
                          -d '{"urls":["https://staging.example.com"]}' \
                          | jq -r '.task_id'
                    """, returnStdout: true).trim()

                    // Wait for scan completion
                    def status = ''
                    while (status != 'succeeded' && status != 'failed') {
                        sleep(60)
                        status = sh(script: """
                            curl -s http://burp-server:1337/v0.1/scan/${scanId} \
                              -H 'Authorization: Bearer \${BURP_API_KEY}' \
                              | jq -r '.status'
                        """, returnStdout: true).trim()
                    }

                    // Fail pipeline if high-severity issues found
                    def highCount = sh(script: """
                        curl -s http://burp-server:1337/v0.1/scan/${scanId} \
                          -H 'Authorization: Bearer \${BURP_API_KEY}' \
                          | jq '[.issue_events[].issue | select(.severity=="high")] | length'
                    """, returnStdout: true).trim()

                    if (highCount.toInteger() > 0) {
                        error("DAST scan found ${highCount} high-severity issues")
                    }
                }
            }
        }
    }
}
```

#### GitLab CI Integration

```yaml
dast_scan:
  stage: test
  image: curlimages/curl
  script:
    - |
      TASK_ID=$(curl -s -X POST "$BURP_URL/v0.1/scan" \
        -H "Content-Type: application/json" \
        -H "Authorization: Bearer $BURP_API_KEY" \
        -d "{\"urls\":[\"$STAGING_URL\"]}" | jq -r '.task_id')

      while true; do
        STATUS=$(curl -s "$BURP_URL/v0.1/scan/$TASK_ID" \
          -H "Authorization: Bearer $BURP_API_KEY" | jq -r '.status')
        [ "$STATUS" = "succeeded" ] || [ "$STATUS" = "failed" ] && break
        sleep 60
      done

      curl -s "$BURP_URL/v0.1/scan/$TASK_ID/report?report_type=HTML" \
        -H "Authorization: Bearer $BURP_API_KEY" -o report.html

      HIGH=$(curl -s "$BURP_URL/v0.1/scan/$TASK_ID" \
        -H "Authorization: Bearer $BURP_API_KEY" \
        | jq '[.issue_events[].issue | select(.severity=="high")] | length')

      [ "$HIGH" -gt 0 ] && exit 1 || exit 0
  artifacts:
    paths:
      - report.html
    when: always
```

#### GitHub Actions Integration

```yaml
name: DAST Scan
on:
  deployment_status:
    states: [success]

jobs:
  burp-scan:
    runs-on: ubuntu-latest
    if: github.event.deployment_status.state == 'success'
    steps:
      - name: Start DAST Scan
        run: |
          TASK_ID=$(curl -s -X POST "${{ secrets.BURP_URL }}/v0.1/scan" \
            -H "Content-Type: application/json" \
            -H "Authorization: Bearer ${{ secrets.BURP_API_KEY }}" \
            -d '{"urls":["${{ github.event.deployment.payload.web_url }}"]}' \
            | jq -r '.task_id')
          echo "TASK_ID=$TASK_ID" >> $GITHUB_ENV

      - name: Wait for Scan
        run: |
          while true; do
            STATUS=$(curl -s "${{ secrets.BURP_URL }}/v0.1/scan/$TASK_ID" \
              -H "Authorization: Bearer ${{ secrets.BURP_API_KEY }}" \
              | jq -r '.status')
            echo "Scan status: $STATUS"
            [[ "$STATUS" == "succeeded" || "$STATUS" == "failed" ]] && break
            sleep 60
          done

      - name: Check Results
        run: |
          RESULTS=$(curl -s "${{ secrets.BURP_URL }}/v0.1/scan/$TASK_ID" \
            -H "Authorization: Bearer ${{ secrets.BURP_API_KEY }}")
          HIGH=$(echo "$RESULTS" | jq '[.issue_events[].issue | select(.severity=="high")] | length')
          echo "High severity issues: $HIGH"
          [ "$HIGH" -gt 0 ] && exit 1 || exit 0
```

### BCheck Custom Scan Checks

BChecks are custom scan checks written in a Burp-specific DSL, introduced as a simpler alternative to writing full Java extensions for scanner checks.

**BCheck structure:**
```
metadata:
    language: v1-beta
    name: "Custom Header Check"
    description: "Checks for sensitive information in custom headers"
    author: "Tester"

given response then
    if {latest.response.headers} matches "X-Debug-Info" then
        report issue:
            name: "Debug Header Exposed"
            severity: low
            confidence: certain
            detail: "The response contains an X-Debug-Info header that may leak internal information."
            remediation: "Remove debug headers from production responses."
    end if
```

**BCheck capabilities:**
- Passive response analysis (header checks, body pattern matching)
- Active request modification and response analysis
- Custom insertion point testing
- Integration with Collaborator for OOB checks

**Deploying BChecks:**
- Save as `.bcheck` files
- Load via Extensions > BChecks
- BChecks run alongside the built-in scanner
- Share BChecks across team members via version control

**Example: Detect API key in response:**
```
metadata:
    language: v1-beta
    name: "API Key Disclosure"
    description: "Detects potential API keys in responses"
    author: "Tester"

given response then
    if {latest.response.body} matches "(api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['\"][a-zA-Z0-9]{20,}" then
        report issue:
            name: "Potential API Key Disclosure"
            severity: high
            confidence: firm
            detail: "The response body contains what appears to be an API key."
            remediation: "Remove API keys from client-facing responses. Use server-side key management."
    end if
```

### Bambda (Java Lambda Filters)

Bambdas are Java lambda expressions used for custom filtering in Burp's Proxy HTTP history and other views.

**Purpose:** Replace complex filter configurations with programmatic filtering logic.

**Syntax:**
```java
// Filter for requests with JSON bodies larger than 1KB
return requestResponse.request().contentType() == ContentType.JSON
    && requestResponse.request().body().length() > 1024;
```

**Common Bambda examples:**

**Find requests with authorization headers:**
```java
return requestResponse.request().hasHeader("Authorization");
```

**Find responses containing email addresses:**
```java
var body = requestResponse.response().bodyToString();
return body.matches(".*[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}.*");
```

**Find large responses (potential data exposure):**
```java
return requestResponse.response() != null
    && requestResponse.response().body().length() > 100000;
```

**Find requests to specific API versions:**
```java
return requestResponse.request().url().contains("/api/v1/");
```

**Bambda vs traditional filters:**
- Bambdas allow arbitrary Java logic, including regex, string operations, and conditional checks
- Traditional filters are limited to predefined criteria
- Bambdas can access request and response objects, headers, body, status codes, and annotations
- Saved Bambdas can be shared as snippets for team consistency

### Automating Repetitive Testing Workflows

**Pre-engagement automation:**
- Create project templates with pre-configured scope, session handling, and extensions
- Export and version-control configuration files
- Script the project setup: create project, import config, load extensions

**During-engagement automation:**
- Use macros for repetitive authentication flows
- BChecks for application-specific vulnerability patterns
- Bambdas for custom traffic filtering as new patterns emerge
- Logger++ export to Elasticsearch for pattern analysis across large datasets

**Post-engagement automation:**
- Script report generation from scan results
- Export findings to vulnerability management platforms
- Archive project files with consistent naming conventions
- Generate metrics (endpoints tested, vulnerability counts, scan coverage)

**Workflow script example (Python):**
```python
"""
Automated engagement workflow:
1. Start Burp with project config
2. Run crawl-and-audit scan
3. Wait for completion
4. Export report
5. Parse results for CI/CD gate decision
"""
import subprocess
import requests
import time
import json

BURP_JAR = "/opt/burp/burpsuite_pro.jar"
CONFIG = "/opt/burp/configs/standard-pentest.json"
API_URL = "http://127.0.0.1:1337/v0.1"
API_KEY = "your-api-key"
TARGET = "https://staging.target.com"

# Start Burp headless
proc = subprocess.Popen([
    "java", "-jar", "-Xmx4g", BURP_JAR,
    f"--config-file={CONFIG}",
    "--unpause-spider-and-scanner"
], stdout=subprocess.DEVNULL)

time.sleep(30)  # Wait for Burp to initialize

# Start scan
headers = {"Authorization": f"Bearer {API_KEY}",
           "Content-Type": "application/json"}
resp = requests.post(f"{API_URL}/scan", headers=headers,
                     json={"urls": [TARGET]})
task_id = resp.json()["task_id"]
print(f"Scan started: {task_id}")

# Monitor scan
while True:
    status = requests.get(f"{API_URL}/scan/{task_id}",
                         headers=headers).json()
    print(f"Status: {status['status']}")
    if status["status"] in ("succeeded", "failed"):
        break
    time.sleep(60)

# Generate report
report = requests.get(
    f"{API_URL}/scan/{task_id}/report?report_type=HTML",
    headers=headers)
with open("dast_report.html", "wb") as f:
    f.write(report.content)

# Summarize findings
issues = [e["issue"] for e in status.get("issue_events", [])
          if e.get("type") == "issue_found"]
by_severity = {}
for issue in issues:
    sev = issue["severity"]
    by_severity[sev] = by_severity.get(sev, 0) + 1

print(f"Findings: {json.dumps(by_severity, indent=2)}")
proc.terminate()
```

## Detection & Mitigation Awareness

Automated scanning in CI/CD pipelines has specific detection characteristics:

- **Predictable timing:** Scans trigger at the same pipeline stage, creating consistent traffic patterns
- **Known source IP:** CI/CD runners typically have static IPs; scanning traffic originates from infrastructure IPs rather than user networks
- **Full coverage patterns:** Automated crawls methodically visit every discovered page, unlike human browsing patterns
- **Scan signatures:** Burp's scanner payloads are well-documented; WAFs with current signatures will flag them

**Pipeline security considerations:**
- Store API keys and credentials in CI/CD secret management (never in code)
- Restrict Burp API access to CI/CD runner IPs only
- Use dedicated test environments; never scan production automatically without explicit approval
- Set scan timeouts to prevent runaway scans from consuming pipeline resources
- Review scan results before failing builds to avoid blocking releases on false positives

## Cross-References

- [Setup and Configuration](setup-and-configuration.md) — project and config file management
- [Scanner](scanner.md) — scan configuration details
- [Extensions Ecosystem](extensions-ecosystem.md) — BChecks and extension automation
- [Content Discovery](../02-reconnaissance/content-discovery.md)
- [Macros and Session Handling](macros-and-session-handling.md) — authenticated automated scanning

## References

- PortSwigger — Burp Suite REST API: https://portswigger.net/burp/documentation/desktop/extensions/rest-api
- PortSwigger — BChecks: https://portswigger.net/burp/documentation/scanner/bchecks
- PortSwigger — Bambdas: https://portswigger.net/burp/documentation/desktop/tools/proxy/http-history/bambda
- PortSwigger — Enterprise Edition: https://portswigger.net/burp/enterprise
- PortSwigger — CI/CD Integration: https://portswigger.net/burp/enterprise/ci-cd
- PortSwigger — Headless Mode: https://portswigger.net/burp/documentation/desktop/getting-started/command-line
