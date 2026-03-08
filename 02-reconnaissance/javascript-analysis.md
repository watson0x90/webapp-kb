# JavaScript Analysis

> **OWASP Mapping:** WSTG-INFO-05 — Review Webpage Content for Information Leakage
> **OWASP Top 10:** A01:2021 Broken Access Control, A05:2021 Security Misconfiguration
> **CWE:** CWE-615 (Inclusion of Sensitive Information in Source Code Comments), CWE-540 (Inclusion of Sensitive Information in Source Code)
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Modern web applications ship significant business logic, API endpoints, authentication flows, and sometimes credentials directly to the client in JavaScript bundles. Single-page applications (SPAs) built with React, Angular, or Vue.js often contain the entire application routing table, API endpoint map, and role-based access control logic in client-side code.

JavaScript analysis is one of the highest-yield, lowest-risk reconnaissance activities available. Downloading and analyzing JavaScript files is indistinguishable from normal browsing behavior, yet it can reveal hidden API endpoints, administrative functionality, hardcoded credentials, API keys, internal hostnames, and DOM-based vulnerability sinks.

This phase should be performed early in the engagement, immediately after technology fingerprinting confirms a JavaScript-heavy application.

## Technical Deep-Dive

### Finding JavaScript Files

#### From HTML Source

```bash
# Extract script sources from HTML
curl -s https://target.com | grep -oP 'src="[^"]*\.js[^"]*"' | sed 's/src="//;s/"//'

# Extract from link tags (module preload)
curl -s https://target.com | grep -oP 'href="[^"]*\.js[^"]*"'

# Extract inline script content
curl -s https://target.com | grep -oP '<script[^>]*>.*?</script>'
```

#### Webpack Chunks and Dynamic Imports

Modern build tools split applications into chunks that are loaded on demand. These chunks often contain functionality not visible during normal browsing.

```bash
# Find chunk references in main bundle
curl -s https://target.com/static/js/main.*.js | grep -oP '"[a-f0-9]+":"\w+"' | head -20

# Common chunk naming patterns
# React/CRA: /static/js/[id].[hash].chunk.js
# Next.js:   /_next/static/chunks/[name]-[hash].js
# Nuxt.js:   /_nuxt/[hash].js
# Vite:      /assets/[name]-[hash].js
# Angular:   /[name].[hash].js

# Enumerate webpack chunks by ID
for i in $(seq 0 100); do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/static/js/${i}.chunk.js")
  [ "$code" = "200" ] && echo "Found chunk: ${i}.chunk.js"
done

# Build manifest enumeration
curl -s https://target.com/asset-manifest.json | jq '.files' 2>/dev/null
curl -s https://target.com/_next/static/buildManifest.js
```

#### Burp Suite HTTP History

In Burp, filter HTTP History by MIME type to isolate JavaScript files:

1. In HTTP History, click the filter bar
2. Check "Show only" > "Script" under MIME type
3. Sort by response size (largest files contain most logic)
4. Right-click > "Send to" for further analysis

### Endpoint Extraction

JavaScript files contain API endpoint paths that map the application's backend surface.

```bash
# LinkFinder - automated endpoint extraction
python3 linkfinder.py -i https://target.com/static/js/main.js -o cli

# Scan all JS files from a domain
python3 linkfinder.py -i https://target.com -d -o results.html

# Manual regex extraction
curl -s https://target.com/static/js/main.js | \
  grep -oP '["'"'"'](\/[a-zA-Z0-9_\-\/]+)["'"'"']' | sort -u

# Extract full URLs
curl -s https://target.com/static/js/main.js | \
  grep -oP 'https?://[a-zA-Z0-9._\-/]+' | sort -u

# Extract fetch/axios calls
curl -s https://target.com/static/js/main.js | \
  grep -oP '(fetch|axios\.(get|post|put|delete|patch))\s*\(\s*["`'"'"'][^"`'"'"']+' | sort -u

# JSParser for endpoint extraction
python3 jsparser.py -u https://target.com/static/js/main.js
```

**Common patterns to search for:**

```javascript
// REST API endpoints
fetch("/api/v1/users")
axios.get("/api/admin/dashboard")
$.ajax({url: "/internal/config"})

// GraphQL endpoints
fetch("/graphql", {body: JSON.stringify({query: "..."})})

// WebSocket endpoints
new WebSocket("wss://api.target.com/ws")

// Internal service URLs
const API_BASE = "https://internal-api.target.com"
const ADMIN_API = "https://admin.target.com/api"
```

### API Key and Secret Detection

Client-side JavaScript should never contain secrets, but it frequently does.

```bash
# SecretFinder - automated secret detection
python3 SecretFinder.py -i https://target.com/static/js/main.js -o cli

# Manual patterns to grep for
curl -s https://target.com/static/js/main.js | grep -iE \
  "(api_key|apikey|api-key|secret|password|token|auth|bearer|aws_access|AKIA[A-Z0-9]{16})"

# Specific API key patterns
curl -s https://target.com/static/js/main.js | grep -oP \
  '(AIza[0-9A-Za-z_-]{35})'           # Google API Key

curl -s https://target.com/static/js/main.js | grep -oP \
  '(AKIA[0-9A-Z]{16})'                 # AWS Access Key

curl -s https://target.com/static/js/main.js | grep -oP \
  '(sk-[a-zA-Z0-9]{48})'               # OpenAI API Key

curl -s https://target.com/static/js/main.js | grep -oP \
  '(ghp_[a-zA-Z0-9]{36})'              # GitHub Personal Access Token

# Search for hardcoded credentials
curl -s https://target.com/static/js/main.js | grep -iE \
  '(username|user|login|email)\s*[:=]\s*["\x27][^"\x27]+'

curl -s https://target.com/static/js/main.js | grep -iE \
  '(password|passwd|pwd|pass)\s*[:=]\s*["\x27][^"\x27]+'
```

**Common secrets found in JS bundles:**

- Google Maps API keys (often unrestricted)
- Firebase API configuration (project ID, API key, messaging sender ID)
- AWS Cognito pool IDs and client IDs
- Stripe publishable keys (less critical) and sometimes secret keys (critical)
- OAuth client IDs and occasionally client secrets
- Internal API tokens and bearer tokens
- Database connection strings (in server-side rendered apps)

### Source Map Analysis

Source maps (`.js.map` files) reverse the minification/bundling process, revealing original source code with meaningful variable names, comments, and file structure.

```bash
# Check for source maps by examining the sourceMappingURL directive
curl -s https://target.com/static/js/main.js | tail -5
# //# sourceMappingURL=main.js.map

# Download source map
curl -s https://target.com/static/js/main.js.map -o main.js.map

# Check if source map exists
curl -sI https://target.com/static/js/main.js.map | head -1

# Common source map paths
# /static/js/main.[hash].js.map
# /_next/static/chunks/[name].js.map
# /assets/[name].[hash].js.map

# Reconstruct source from source map
# Use unwebpack-sourcemap or source-map-tools
npx unwebpack-sourcemap main.js.map output_directory/

# smap - extract source from map files
npx @nicedoc/smap main.js.map
```

Source maps reveal the entire original project structure, including:
- Component hierarchy and file organization
- Environment variable usage patterns
- Comments with TODO items, security notes, and developer discussions
- Import paths revealing internal package names
- Test files that may reference test credentials or endpoints

### Webpack/Vite Chunk Analysis for Hidden Routes

SPA routing tables in JavaScript reveal every page in the application, including admin panels and feature-flagged pages.

```bash
# Download and beautify main bundle
curl -s https://target.com/static/js/main.js | js-beautify > main_beautified.js

# Search for route definitions
grep -nE '(path|route)\s*:\s*["\x27/]' main_beautified.js

# React Router patterns
grep -nE 'Route\s+(path|element)=' main_beautified.js
grep -nE 'createBrowserRouter|createRoutesFromElements' main_beautified.js

# Vue Router patterns
grep -nE 'routes\s*:\s*\[' main_beautified.js
grep -nE "path\s*:\s*['\"/]" main_beautified.js

# Angular route patterns
grep -nE 'loadChildren|loadComponent' main_beautified.js

# Next.js page routes (in buildManifest)
curl -s https://target.com/_next/static/buildManifest.js | js-beautify | grep -E "pages/"
```

**What to look for in routes:**

```javascript
// Admin routes
{path: "/admin/*", component: AdminDashboard}
{path: "/internal/users", element: <UserManagement/>}
{path: "/debug", component: DebugPanel}

// Feature-flagged routes
{path: "/beta/new-feature", component: BetaFeature}
{path: "/v2/dashboard", element: <NewDashboard/>}

// API versioning clues
{path: "/api/v3/*", ...}  // v3 exists but not documented
```

### DOM Sink Identification for XSS

Identify potential DOM-based XSS sinks in JavaScript code.

```bash
# Search for dangerous DOM sinks
curl -s https://target.com/static/js/main.js | grep -nE \
  '(innerHTML|outerHTML|document\.write|\.html\(|eval\(|setTimeout\(|setInterval\(|Function\(|\.insertAdjacentHTML)'

# Search for source-to-sink flows
curl -s https://target.com/static/js/main.js | grep -nE \
  '(location\.hash|location\.search|location\.href|document\.URL|document\.referrer|window\.name|postMessage)'

# URL parameter handling
curl -s https://target.com/static/js/main.js | grep -nE \
  '(URLSearchParams|getParameter|queryString|\.param\(|\.query\.)'

# dangerouslySetInnerHTML in React
curl -s https://target.com/static/js/main.js | grep -n 'dangerouslySetInnerHTML'

# v-html in Vue.js
curl -s https://target.com/static/js/main.js | grep -n 'v-html'

# [innerHTML] binding in Angular
curl -s https://target.com/static/js/main.js | grep -n 'innerHTML'
```

### Client-Side Routing Analysis

Understanding client-side routing reveals the full application structure and access control model.

```bash
# Extract all route paths from a React application
curl -s https://target.com/static/js/main.js | \
  grep -oP 'path\s*:\s*"(/[^"]*)"' | sort -u

# Look for role-based route guards
curl -s https://target.com/static/js/main.js | \
  grep -nE '(isAdmin|isAuthenticated|hasRole|requireAuth|PrivateRoute|AuthGuard|canActivate)'

# Feature flags
curl -s https://target.com/static/js/main.js | \
  grep -nE '(featureFlag|feature_flag|isEnabled|toggleFeature|launchDarkly|flagsmith)'
```

### Automated Tool Workflow

```bash
# Comprehensive JS analysis pipeline

# 1. Collect all JS URLs
echo "https://target.com" | gau | grep "\.js$" | sort -u > js_urls.txt
echo "https://target.com" | waybackurls | grep "\.js$" | sort -u >> js_urls.txt
sort -u js_urls.txt -o js_urls.txt

# 2. Download all JS files
mkdir -p js_files
while read url; do
  filename=$(echo "$url" | md5sum | cut -d' ' -f1).js
  curl -s "$url" -o "js_files/$filename"
done < js_urls.txt

# 3. Run LinkFinder on each file
for f in js_files/*.js; do
  echo "=== $f ==="
  python3 linkfinder.py -i "$f" -o cli 2>/dev/null
done > endpoints.txt

# 4. Run SecretFinder on each file
for f in js_files/*.js; do
  python3 SecretFinder.py -i "$f" -o cli 2>/dev/null
done > secrets.txt

# 5. Check for vulnerable libraries
retire --jspath js_files/ --outputformat json --outputpath retire_results.json

# 6. JSHole for additional analysis
jshole -u https://target.com -o jshole_results.txt
```

### Burp Suite Integration

1. **HTTP History Filtering**: Filter by MIME type "script" to view all loaded JS files
2. **Target Sitemap**: Expand the target's sitemap tree to see all JS file paths
3. **Search**: Use Burp's search functionality (Ctrl+Shift+F) to search across all captured JS responses for secrets, endpoints, and sinks
4. **Extensions**:
   - **JS Link Finder** (BApp Store): Extracts endpoints from JS responses
   - **JS Miner**: Finds secrets and interesting strings in JS
   - **Retire.js** (BApp Store): Identifies known-vulnerable JS libraries
   - **Software Vulnerability Scanner**: Maps detected library versions to CVEs
5. **Passive Scanner**: Burp's passive scanner automatically flags some JS issues (source maps, sensitive data in responses)

### Tools Summary

| Tool | Purpose | Command |
|------|---------|---------|
| LinkFinder | Endpoint extraction from JS | `python3 linkfinder.py -i URL -o cli` |
| JSParser | JS endpoint parsing | `python3 jsparser.py -u URL` |
| SecretFinder | Secret/key detection in JS | `python3 SecretFinder.py -i URL -o cli` |
| RetireJS | Vulnerable JS library detection | `retire --jspath ./js/ --outputformat json` |
| JSHole | Hidden endpoint/secret discovery | `jshole -u URL` |
| js-beautify | JS deobfuscation/beautification | `js-beautify input.js > output.js` |
| unwebpack-sourcemap | Source map extraction | `npx unwebpack-sourcemap file.js.map out/` |

## Detection & Mitigation Awareness

JavaScript analysis generates minimal detectable traffic since downloading JS files is normal browser behavior. Defenders cannot distinguish analytical downloads from regular page loads.

**Mitigations that affect testing:**

- **Source map removal in production**: Most mature applications strip `.map` files from production builds; check staging/development environments
- **Code obfuscation**: Tools like JavaScript Obfuscator make analysis harder but not impossible; use js-beautify and deobfuscation tools
- **Content Security Policy**: CSP headers may indicate security awareness and affect client-side attack vectors
- **API key restrictions**: Well-configured API keys are domain-restricted and cannot be abused from other origins
- **Tree shaking**: Modern bundlers may remove unused code, limiting route discovery

**Recommendations for testers:**

- Always check for source maps first, as they provide the highest-quality intelligence
- Compare JS bundles across environments (production vs staging) if accessible
- Monitor for dynamically loaded chunks during authenticated browsing
- Re-analyze JS after authentication, as different bundles may load for authenticated users

## Cross-References

- [DOM-Based XSS](../07-client-side-attacks/xss-dom.md)
- [Source Code Exposure](../12-error-handling-and-info-disclosure/source-code-exposure.md)
- [Content Discovery](content-discovery.md)
- [Technology Fingerprinting](technology-fingerprinting.md)

## References

- [OWASP WSTG: Review Webpage Content for Information Leakage](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage)
- [LinkFinder](https://github.com/GerbenJav);avado/LinkFinder)
- [SecretFinder](https://github.com/m4ll0k/SecretFinder)
- [RetireJS](https://github.com/retirejs/retire.js/)
- [JSHole](https://github.com/nicedoc/jshole)
- [unwebpack-sourcemap](https://github.com/nicedoc/unwebpack-sourcemap)
- [JavaScript Deobfuscation - HackTricks](https://book.hacktricks.xyz/pentesting-web/deserialization/javascript-deobfuscation)
