# Proxy and Intercept

> **OWASP Mapping:** Tooling — supports multiple WSTG categories
> **Detection Risk:** Low (passive proxying) / Medium (active modification)
> **Impact Risk:** N/A

---

## Strategic Overview

The proxy is the foundation of all Burp Suite testing. Every HTTP/HTTPS request flowing between the browser and the target application passes through Burp's proxy, enabling inspection, modification, and logging. Understanding when to intercept versus passively log is a critical efficiency decision. Most experienced testers leave intercept off during initial application mapping and enable it selectively when testing specific functionality.

The proxy serves dual purposes: passive reconnaissance (building the site map and HTTP history) and active testing (modifying requests and responses in transit). Match-and-replace rules automate repetitive modifications, while interception rules let you focus on the traffic that matters.

## Technical Deep-Dive

### Intercept Mode Strategy

**When to leave intercept OFF:**
- Initial application walkthrough and mapping
- Running the scanner against the site map
- Building baseline HTTP history for analysis
- Browsing through low-risk informational pages

**When to turn intercept ON:**
- Submitting sensitive forms (login, payment, profile updates)
- Testing authorization by modifying user identifiers
- Injecting payloads into specific parameters
- Examining redirect chains step by step
- Testing multi-step workflows where parameter manipulation is needed between steps

**Workflow tip:** Use the "Intercept is off" button (Proxy > Intercept tab) to toggle. When intercept is on and a request is caught, you can Forward (send as-is or after editing), Drop (discard), or send to other tools (Repeater, Intruder) via right-click or hotkeys.

### Request and Response Interception Rules

Burp allows fine-grained control over which requests and responses are intercepted.

**Request interception rules** (Settings > Proxy > Request interception rules):
- Default rules intercept only in-scope requests
- Add rules based on: URL, method, file extension, listener port, parameter name
- Example: intercept only POST requests to avoid stopping on every GET
- Example: intercept requests containing a specific parameter name (e.g., `user_id`, `role`)

**Response interception rules** (Settings > Proxy > Response interception rules):
- Disabled by default; enable when you need to modify server responses
- Useful for: removing client-side validation, modifying JavaScript, changing hidden form fields
- Rule: "Intercept responses that were intercepted by request rules" ensures you only see responses to requests you cared about
- Example: intercept responses containing `Set-Cookie` to observe session token issuance

### Match and Replace Rules

Match-and-replace rules automatically modify requests or responses passing through the proxy without manual interception. This is one of Burp's most powerful efficiency features.

**Configuration:** Settings > Proxy > Match and replace rules

**Common use cases:**

| Purpose | Match | Replace | Scope |
|---|---|---|---|
| Change User-Agent | `User-Agent: .*` | `User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)...` | Request header |
| Remove CSP | `Content-Security-Policy: .*` | (empty) | Response header |
| Remove X-Frame-Options | `X-Frame-Options: .*` | (empty) | Response header |
| Add custom header | (empty) | `X-Custom-Header: test` | Request header |
| Disable HSTS | `Strict-Transport-Security: .*` | (empty) | Response header |
| Force HTTP/1.1 | `HTTP/2` | `HTTP/1.1` | Request first line |
| Replace auth token | `Authorization: Bearer old_token` | `Authorization: Bearer new_token` | Request header |

**Regex support:**
- Match-and-replace supports regex patterns
- Use capture groups: match `(session=)[a-f0-9]+` replace `$1injected_value`
- Test regex carefully; overly broad patterns can break application functionality

**Body replacement:**
- Match in request body to swap parameter values automatically
- Useful for maintaining a modified value across all requests during a test phase
- Example: replace `"role":"user"` with `"role":"admin"` in JSON bodies

### WebSocket Message Interception

Burp supports WebSocket interception alongside standard HTTP traffic.

**Setup:**
- WebSocket connections are automatically captured when established through the proxy
- View WebSocket history in the dedicated WebSocket history tab
- Messages display direction (client-to-server, server-to-client), data, and timestamps

**Interception:**
- Enable WebSocket interception via Settings > Proxy > WebSocket interception rules
- Intercept rules support filtering by payload content, direction, and connection URL
- Modify messages in-flight, which is useful for testing real-time features (chat, notifications, live updates)

**Testing considerations:**
- Some applications use WebSockets for all data transport (SPAs with socket.io, SignalR)
- Test for injection vulnerabilities in WebSocket message payloads
- Check for authorization issues by replaying messages from different sessions
- Send modified WebSocket messages to Repeater for systematic testing

### HTTP History Filtering and Searching

The HTTP history (Proxy > HTTP history) is the central log of all proxied traffic. Efficient filtering is essential for large engagements.

**Filter bar options:**
- Filter by MIME type (HTML, script, JSON, XML, images)
- Filter by status code (2xx, 3xx, 4xx, 5xx)
- Filter by search term in URL, headers, body, or comments
- Show only in-scope items (most common filter)
- Show only parameterized requests (requests with query strings or POST bodies)
- Filter by file extension to exclude static assets
- Filter by listener port (useful with multiple listeners)
- Negative filters: hide specific MIME types, status codes, or extensions

**Search across history:**
- Use the search bar to find specific strings across all requests and responses
- Supports regex search for pattern matching
- Search within request headers, response headers, request body, response body, or URL

**Efficient review workflow:**
1. Filter to in-scope, parameterized requests
2. Sort by URL to group endpoints
3. Review each endpoint's parameters and responses
4. Use comments and highlights to track progress

### Highlight and Comment Features

Color highlighting and comments provide visual tracking of testing progress.

**Highlights:**
- Right-click any history item > Highlight > choose color
- Suggested color scheme:
  - Red: confirmed vulnerability
  - Orange: potential vulnerability requiring further investigation
  - Yellow: interesting functionality or behavior
  - Green: tested and clean
  - Blue: authentication-related requests
  - Gray: informational / noted for report

**Comments:**
- Right-click > Add comment, or double-click the comment column
- Use comments to note: test status, vulnerability details, parameter names of interest
- Comments persist in the project file and are visible when filtering
- Comments are searchable through the filter bar

### Invisible Proxying

For testing non-proxy-aware clients (thick clients, mobile apps that ignore proxy settings, IoT devices):

**Configuration:**
- Proxy > Proxy settings > enable "Support invisible proxying" on the relevant listener
- Requires DNS or hosts file manipulation to redirect traffic to Burp's listener
- Configure the listener on the same port the application expects (typically 80 or 443)

**How it works:**
- Burp examines the Host header (or SNI for HTTPS) to determine the target server
- No CONNECT tunnel is established; Burp acts as the destination server
- The client believes it is communicating directly with the target

**Setup steps:**
1. Add a proxy listener on the target port (e.g., 443) with "Support invisible proxying" enabled
2. Configure DNS or the hosts file to resolve the target hostname to `127.0.0.1` (or Burp's IP)
3. For HTTPS, install Burp's CA certificate on the client device
4. If the application connects to multiple hosts, use per-host DNS redirection or iptables rules

### HTTPS Interception and TLS Pass-Through

**HTTPS interception mechanics:**
- Burp performs a TLS man-in-the-middle using its CA certificate
- For each target host, Burp dynamically generates a certificate signed by its CA
- The client trusts this certificate because Burp's CA is installed as a trusted root

**TLS pass-through:**
- For hosts that should not be intercepted (certificate pinning, out-of-scope, causes errors)
- Settings > Network > TLS > TLS pass-through
- Add hostnames or IP addresses; Burp forwards the TLS connection without interception
- Common pass-through targets: `*.google.com`, `*.microsoft.com`, browser telemetry domains

**Certificate pinning handling:**
- Applications with certificate pinning will reject Burp's generated certificates
- Solutions: disable pinning on the client (Frida, Objection), use TLS pass-through, or configure a custom certificate
- For mobile apps, use tools like `ssl-kill-switch2` (iOS) or `TrustMeAlready` (Android)

**HTTP/2 support:**
- Burp supports HTTP/2 natively since late 2022
- Toggle HTTP/2 in Settings > Network > HTTP
- HTTP/2 request smuggling tests require HTTP/2 to be enabled
- Downgrade to HTTP/1.1 via match-and-replace if needed for specific tests

## Detection & Mitigation Awareness

Defenders and WAFs may detect proxied traffic through several indicators:

- **TLS fingerprinting:** Burp's Java TLS stack produces distinct JA3/JA4 hashes. Use the embedded Chromium browser for a more realistic fingerprint, or configure Burp to use specific cipher suites.
- **Header ordering:** Proxy-modified requests may have different header ordering than genuine browser requests. Modern Burp preserves original ordering, but match-and-replace rules that add headers will append them.
- **Timing anomalies:** Intercepted requests have variable delays. Automated WAF rules looking for request timing patterns may flag inconsistencies.
- **Certificate pinning alerts:** Applications with pinning that detect Burp's certificate will log failures server-side, potentially alerting defenders.
- **Request patterns:** Rapid replays from Repeater or sequential parameter changes may trigger rate limiting or anomaly detection.

## Cross-References

- [Setup and Configuration](setup-and-configuration.md)
- [Repeater](repeater.md)
- [Intruder](intruder.md)
- [Macros and Session Handling](macros-and-session-handling.md)
- [Extensions Ecosystem](extensions-ecosystem.md)
- [WAF and Filter Evasion](../13-waf-and-filter-evasion/encoding-bypass.md)

## References

- PortSwigger — Proxy Documentation: https://portswigger.net/burp/documentation/desktop/tools/proxy
- PortSwigger — Intercepting HTTP Traffic: https://portswigger.net/burp/documentation/desktop/tools/proxy/intercept
- PortSwigger — Match and Replace: https://portswigger.net/burp/documentation/desktop/settings/proxy/match-and-replace
- PortSwigger — Invisible Proxying: https://portswigger.net/burp/documentation/desktop/tools/proxy/invisible
- PortSwigger — WebSocket Testing: https://portswigger.net/burp/documentation/desktop/tools/proxy/websockets
