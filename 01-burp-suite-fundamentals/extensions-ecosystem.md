# Extensions Ecosystem

> **OWASP Mapping:** Tooling — supports multiple WSTG categories
> **Detection Risk:** Varies by extension (passive extensions: Low; active extensions: Medium-High)
> **Impact Risk:** N/A

---

## Strategic Overview

Burp Suite's extension ecosystem transforms the tool from a standalone proxy into a customizable testing platform. The BApp Store hosts hundreds of community and PortSwigger-authored extensions that add capabilities ranging from enhanced logging to specialized vulnerability scanners. Knowing which extensions to install and how to leverage them is a force multiplier for any web application penetration tester.

The right extension set depends on the engagement type. A standard web app pentest, an API assessment, and a thick-client test each benefit from different extensions. Build a core set of always-installed extensions and supplement with engagement-specific tools.

## Technical Deep-Dive

### BApp Store Overview

**Installation:**
- Extensions > BApp Store (within Burp Suite)
- Browse by category, popularity, or search
- One-click install for most extensions
- Some extensions require Jython (Python) or JRuby runtimes to be configured

**Runtime configuration:**
- Settings > Extensions > Python environment: point to the Jython standalone JAR
- Settings > Extensions > Ruby environment: point to the JRuby JAR
- Download Jython from jython.org; JRuby from jruby.org
- Most popular extensions are Java-based and require no additional runtime

**Extension management:**
- Enable/disable extensions without uninstalling
- Set extension load order (some extensions depend on others)
- Review extension output and error tabs for debugging
- Extensions can consume significant memory; disable unused extensions to improve performance

### Essential Extensions

#### Logger++ (Enhanced Logging)

**Purpose:** Advanced HTTP logging with filtering, colorization, and export capabilities beyond the built-in proxy history.

**Key features:**
- Log traffic from all Burp tools (Proxy, Scanner, Intruder, Repeater, Extensions)
- Custom column definitions using regex extraction
- Advanced filters with boolean operators
- Export to CSV, JSON, or Elasticsearch
- Colorize rows based on matching rules

**Use case:** During large engagements, filter all requests containing a specific parameter across all tools to track where a value appears.

#### Autorize (Authorization Testing)

**Purpose:** Automated authorization testing by replaying requests with different session tokens.

**Key features:**
- Configure a low-privilege session cookie
- Autorize automatically replays every request with the low-privilege token
- Compares responses to identify authorization failures
- Color-coded results: red (bypassed), yellow (potentially bypassed), green (enforced)

**Use case:** Browse the application as an admin while Autorize simultaneously tests every endpoint with a regular user's session. Instantly identifies all endpoints missing authorization checks.

**Configuration:**
1. Log in as a low-privilege user, copy the session cookie
2. Paste into Autorize's cookie configuration
3. Enable Autorize
4. Browse the application as an admin
5. Review Autorize results for authorization bypasses

#### Param Miner (Hidden Parameter Discovery)

**Purpose:** Discovers hidden or undocumented parameters that the application accepts but does not expose in its UI.

**Key features:**
- Mines for hidden query parameters, headers, and cookies
- Uses a large built-in wordlist plus custom lists
- Detects parameters that change application behavior (response differences)
- Identifies cache poisoning vectors via unkeyed parameters

**Use case:** Find debug parameters (`debug=true`, `admin=1`, `test=1`), undocumented API parameters, and web cache poisoning opportunities.

#### Turbo Intruder (High-Speed Attacks)

**Purpose:** Python-scriptable HTTP request engine for high-speed and complex attacks.

**Key features:**
- Significantly faster than Intruder (10,000+ requests/second)
- Python scripting for custom attack logic
- Single-packet attack for race conditions
- HTTP/2 support for request smuggling
- Conditional attack logic based on responses

**Use case:** Race condition testing where multiple requests must arrive at the server simultaneously. Single-packet attack sends all requests in one TCP packet, ensuring near-simultaneous processing.

**Example script (race condition):**
```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                          concurrentConnections=1,
                          engine=Engine.BURP2)
    for i in range(20):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')

def handleResponse(req, interesting):
    table.add(req)
```

#### Hackvertor (Tag-Based Encoding)

**Purpose:** Tag-based encoding/decoding system that dynamically encodes payloads at send time.

**Key features:**
- Tags are processed when the request is sent, not when written
- Supports nesting: `<@base64><@url_encode>payload<@/url_encode><@/base64>`
- Custom tag definitions
- Auto-decode incoming values
- Avoids manual re-encoding after each payload modification

**Use case:** When testing a parameter that requires Base64-encoded JSON containing a URL-encoded XSS payload, Hackvertor tags handle the encoding chain automatically with each Repeater send.

#### AuthMatrix (Role-Based Testing)

**Purpose:** Comprehensive role-based access control testing with a matrix view.

**Key features:**
- Define user roles and their session tokens
- Mark which roles should have access to which endpoints
- Runs all combinations and reports mismatches
- Visual matrix of access control results

**Use case:** Test a multi-role application (admin, manager, user, unauthenticated) against all sensitive endpoints systematically.

#### ActiveScan++ (Enhanced Scanning)

**Purpose:** Extends the built-in scanner with additional checks.

**Key features:**
- Host header injection tests
- XML injection checks
- Input transformation detection
- Cache poisoning checks via Param Miner integration
- CVE-specific checks

**Use case:** Supplement Burp's built-in scanner for a more thorough automated assessment without running a separate tool.

#### Collaborator Everywhere (OOB Testing)

**Purpose:** Injects Collaborator payloads into all outgoing requests to detect out-of-band interactions.

**Key features:**
- Adds Collaborator payloads to various headers (Referer, X-Forwarded-For, True-Client-IP, etc.)
- Detects blind SSRF, blind XSS, header injection, and email header injection
- Passive detection — no additional active scanning required

**Use case:** Discover blind SSRF where the server makes outbound requests based on header values. The Collaborator callback confirms the vulnerability even when the response shows no indication.

#### JWT Editor (JWT Manipulation)

**Purpose:** View, edit, and attack JSON Web Tokens.

**Key features:**
- Decode and edit JWT claims in a structured editor
- Sign tokens with custom keys
- Attack algorithms: none algorithm, key confusion (RS256 to HS256), JWK/JKU injection
- Embedded JWK server for serving attacker-controlled keys

**Use case:** Test JWT-based authentication by modifying claims (user role, user ID) and testing various signing attacks.

#### HTTP Request Smuggler

**Purpose:** Detects and exploits HTTP request smuggling vulnerabilities.

**Key features:**
- Automated detection of CL.TE, TE.CL, and TE.TE smuggling
- HTTP/2 downgrade smuggling (H2.CL, H2.TE)
- Generates exploit payloads for confirmed vulnerabilities
- Scan individual requests or passively detect indicators

**Use case:** Test front-end/back-end server combinations for request smuggling, which can lead to cache poisoning, request routing bypass, and cross-user attacks.

#### JSON Beautifier

**Purpose:** Automatically formats JSON in Burp's request/response views.

**Key features:**
- Pretty-prints JSON responses for readability
- Syntax highlighting
- Collapsible nodes for large JSON structures

**Use case:** Working with REST APIs that return large JSON payloads; beautification makes manual analysis feasible.

#### InQL (GraphQL Testing)

**Purpose:** GraphQL endpoint discovery, schema introspection, and query manipulation.

**Key features:**
- Automatic introspection query execution
- Schema visualization and exploration
- Query generation from schema
- Point-and-click query construction
- Batch query attacks

**Use case:** Discover the full GraphQL schema, identify sensitive queries and mutations, test for authorization bypass on individual fields and types.

### Writing Custom Extensions

**Language options:**
- **Java:** Best performance, full API access, no additional runtime needed
- **Python (Jython):** Faster development, simpler syntax, requires Jython runtime
- **Ruby (JRuby):** Rarely used; requires JRuby runtime

**Extension API fundamentals:**

**IHttpListener** — intercept and modify HTTP traffic:
```java
public class MyExtension implements IBurpExtender, IHttpListener {
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        callbacks.registerHttpListener(this);
    }
    public void processHttpMessage(int toolFlag, boolean isRequest,
                                    IHttpRequestResponse message) {
        // Modify requests or responses in transit
    }
}
```

**IScannerCheck** — add custom scanner checks:
```java
public class CustomCheck implements IScannerCheck {
    public List<IScanIssue> doPassiveScan(
            IHttpRequestResponse baseRequestResponse) {
        // Analyze response for custom vulnerability patterns
        return issues;
    }
    public List<IScanIssue> doActiveScan(
            IHttpRequestResponse baseRequestResponse,
            IScannerInsertionPoint insertionPoint) {
        // Send modified requests and analyze responses
        return issues;
    }
}
```

**IContextMenuFactory** — add right-click menu items:
```java
public class MenuFactory implements IContextMenuFactory {
    public List<JMenuItem> createMenuItems(
            IContextMenuInvocation invocation) {
        JMenuItem item = new JMenuItem("My Custom Action");
        item.addActionListener(e -> {
            // Custom action on selected request
        });
        return Collections.singletonList(item);
    }
}
```

**Montoya API (new API):**
- PortSwigger introduced the Montoya API as a modern replacement for the legacy API
- Cleaner, more intuitive interface design
- Better documentation and examples
- New extensions should prefer the Montoya API
- Access via `MontoyaApi` parameter in the `initialize` method

### Debugging Extensions

- Extension output: Extensions > your extension > Output tab
- Extension errors: Extensions > your extension > Errors tab
- Add `System.out.println()` or `print()` statements for debugging
- For Java extensions, attach a debugger to the Burp JVM process
- Test extensions in a controlled environment before using on client engagements
- Check for memory leaks in long-running extensions by monitoring Burp's memory usage

## Detection & Mitigation Awareness

Extensions vary widely in their network footprint:

- **Passive extensions** (Logger++, JSON Beautifier): no additional traffic, invisible to defenders
- **Semi-active extensions** (Autorize, AuthMatrix): replay existing requests with modified tokens; volume depends on browsing activity
- **Active extensions** (ActiveScan++, Param Miner, Collaborator Everywhere): generate additional requests and payloads; detectable by WAFs and IDS
- **Collaborator-based extensions:** generate DNS and HTTP callbacks to `*.oastify.com` (or custom Collaborator); some organizations block Collaborator domains

## Cross-References

- [Setup and Configuration](setup-and-configuration.md) — Jython/JRuby runtime setup
- [Intruder](intruder.md) — Turbo Intruder as Intruder alternative
- [Scanner](scanner.md) — ActiveScan++ enhancement
- [Decoder and Comparer](decoder-and-comparer.md) — Hackvertor as Decoder alternative
- [Authorization Testing](../04-authorization/idor-testing.md) — Autorize and AuthMatrix usage
- [JWT Attacks](../11-cryptography-and-tokens/jwt-attacks.md) — JWT Editor usage
- [GraphQL Testing](../08-api-testing/graphql-security.md) — InQL usage
- [Request Smuggling](../09-advanced-web-attacks/request-smuggling.md) — HTTP Request Smuggler

## References

- PortSwigger — BApp Store: https://portswigger.net/bappstore
- PortSwigger — Extension Writing Tutorial: https://portswigger.net/burp/documentation/desktop/extensions/creating
- PortSwigger — Montoya API Documentation: https://portswigger.net/burp/documentation/desktop/extensions/creating/montoya-api
- PortSwigger — Turbo Intruder: https://portswigger.net/research/turbo-intruder-embracing-the-billion-request-attack
- Autorize GitHub: https://github.com/PortSwigger/autorize
- Hackvertor GitHub: https://github.com/portswigger/hackvertor
