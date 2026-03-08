# Setup and Configuration

> **OWASP Mapping:** Tooling — supports multiple WSTG categories
> **Detection Risk:** N/A
> **Impact Risk:** N/A

---

## Strategic Overview

Burp Suite is the primary tool for web application penetration testing. Proper setup directly impacts testing efficiency and coverage. Time invested in configuration before an engagement pays dividends throughout the assessment. This guide covers Burp Suite Professional 2025/2026, noting Community Edition limitations where relevant.

The difference between Pro and Community is substantial for professional testing: Community lacks the scanner, Collaborator client, content discovery, certain Intruder payload types, and has throttled Intruder speed. Pro also provides project files for persistent state across sessions, making it essential for multi-day engagements.

## Technical Deep-Dive

### Installation and Java Requirements

Burp Suite ships with a bundled JRE since version 2022, eliminating most Java compatibility issues. However, performance tuning remains critical.

**Memory allocation** is the single most impactful configuration change. The default allocation is often insufficient for large applications:

- Edit the startup script or use command-line flags:
  ```
  java -jar -Xmx4g -Xms2g burpsuite_pro.jar
  ```
- For large engagements (10,000+ pages), allocate 4-8 GB minimum
- On the installer version, modify `BurpSuitePro.vmoptions`:
  ```
  -Xmx6g
  -Xms2g
  ```
- Monitor memory usage via the dashboard; if Burp becomes sluggish during scanning, increase allocation

**Startup options:**
- `-Djava.net.preferIPv4Stack=true` forces IPv4 when DNS resolution is slow
- `--disable-extensions` starts Burp without loading extensions, useful for troubleshooting crashes
- `--config-file=project-config.json` loads a configuration file on startup

### Proxy Listener Setup

The default listener binds to `127.0.0.1:8080`. For most desktop testing this is sufficient, but several scenarios require additional listeners:

**Standard configuration:**
- Proxy > Proxy settings > Proxy listeners
- Default: `127.0.0.1:8080` (loopback only)
- Add listeners on different ports for testing multiple applications simultaneously

**Mobile device testing:**
- Bind to `0.0.0.0:8080` or the specific network interface IP
- Ensure firewall rules permit inbound connections on the listener port
- On the mobile device, configure the Wi-Fi proxy to point to your machine's IP and port

**Additional listener scenarios:**
- Port 443 listener with TLS for invisible proxying
- Separate listeners per target for clean traffic separation
- Listener on port 80/443 with redirect rules for DNS-based interception

### Browser Proxy Configuration

**FoxyProxy (recommended for Firefox/Chrome):**
1. Install the FoxyProxy extension
2. Create a new proxy profile: SOCKS/HTTP proxy at `127.0.0.1:8080`
3. Define URL patterns to selectively proxy only target traffic
4. Toggle between profiles during testing to avoid proxying unrelated traffic

**System proxy (Windows):**
- Settings > Network & Internet > Proxy > Manual proxy setup
- Address: `127.0.0.1`, Port: `8080`
- Add bypass entries for internal addresses not under test

**Burp's embedded browser:**
- Pre-configured to use Burp's proxy with its CA already trusted
- Chromium-based, supports modern web apps
- Ideal for quick testing; use a standalone browser for complex scenarios

### CA Certificate Installation

Burp generates a unique CA certificate per installation. This certificate must be trusted by the client to intercept HTTPS without errors.

**Browser installation:**
1. Navigate to `http://burpsuite` (or `http://127.0.0.1:8080`) while proxying
2. Download the CA certificate (DER format)
3. Firefox: Settings > Privacy & Security > Certificates > Import (trust for websites)
4. Chrome: Uses OS certificate store

**Operating system installation:**
- **Windows:** Double-click the `.der` file > Install Certificate > Local Machine > Trusted Root Certification Authorities
- **macOS:** Import into Keychain Access > System keychain > mark as "Always Trust"
- **Linux:** Copy to `/usr/local/share/ca-certificates/` as `.crt`, run `sudo update-ca-certificates`

**Mobile devices:**
- **iOS:** Email or host the cert, install profile, then Settings > General > About > Certificate Trust Settings > enable
- **Android 7+:** User-installed CAs are not trusted by default; requires either rooted device, app modification to trust user CAs, or Magisk module for system CA injection

### Project File Management

Project files (`.burp`) store all testing state: proxy history, scan results, notes, site maps.

**Best practices:**
- Create a new project per engagement with a descriptive name
- Save projects to fast local storage (SSD), not network drives
- Use "Save copy" periodically during long sessions as a backup
- Project files can grow very large (10+ GB for extensive scans); plan disk space accordingly
- Configuration can be exported separately as JSON for reuse across projects

**Configuration files:**
- Export project-level and user-level settings as JSON
- Maintain a library of configurations for different engagement types (API testing, thick client, standard web app)
- User settings persist across projects (hotkeys, UI preferences, extension loading)
- Project settings are per-engagement (scope, session handling, scan config)

### Upstream Proxy and SOCKS Support

When testing through a corporate proxy or VPN:

**Upstream HTTP proxy:**
- Settings > Network > Connections > Upstream proxy servers
- Configure per-destination-host rules (useful when some targets require a proxy and others do not)
- Supports NTLM and Basic authentication

**SOCKS proxy:**
- Settings > Network > Connections > SOCKS proxy
- Enter SOCKS host and port (e.g., SSH tunnel: `127.0.0.1:9050`)
- Enable "Do DNS lookups over SOCKS proxy" when the target DNS is only resolvable through the tunnel
- Useful for pivoting through compromised hosts during internal engagements

### Target Scope Configuration

Scope is critical for keeping testing focused and legal. Define it early.

**Include in scope:**
- Add target domains, IP ranges, and specific paths
- Use the "Add to scope" right-click option from proxy history or site map
- Regex patterns for complex scoping: `^https?://.*\.example\.com/.*$`

**Exclude from scope:**
- Logout URLs (prevent accidental session termination)
- Third-party domains (analytics, CDNs unless in scope)
- Administrative endpoints if out of scope per the rules of engagement
- Static asset paths to reduce noise: `/static/`, `/assets/`, `*.css`, `*.woff2`

**Scope-driven filtering:**
- Configure proxy to only intercept in-scope traffic
- Set scanner to only scan in-scope items
- Filter proxy history and site map views to scope

### SSL/TLS Settings and Client Certificates

**TLS configuration:**
- Settings > Network > TLS
- Enable/disable specific TLS versions and cipher suites
- For legacy applications, you may need to enable TLS 1.0/1.1
- Custom server certificate trust: add self-signed or internal CA certificates

**Client certificates:**
- Required when the application uses mutual TLS (mTLS)
- Settings > Network > TLS > Client TLS certificates
- Add PKCS#12 files with the associated passphrase
- Map certificates to specific destination hosts

**TLS pass-through:**
- For hosts where interception is unnecessary or causes issues (e.g., certificate pinning)
- Settings > Network > TLS > TLS pass-through rules
- Add hostnames to pass traffic through without interception

### Hotkeys and Workspace Layout

**Essential hotkeys:**
| Action | Default Hotkey |
|---|---|
| Send to Repeater | Ctrl+R |
| Send to Intruder | Ctrl+I |
| Toggle intercept | Ctrl+T (custom) |
| Forward intercepted request | Ctrl+F (custom) |
| Switch tabs | Ctrl+Shift+Left/Right |
| Search | Ctrl+Shift+F |

**Workspace layout tips:**
- Detach tabs to a second monitor (right-click tab > Detach)
- Keep Repeater and Proxy History visible simultaneously
- Use the Target site map as your primary navigation during manual testing
- Color-code Repeater tabs by test type (SQLi, auth, IDOR)
- The Inspector panel (right side of request/response) provides structured parameter editing without modifying raw text

## Detection & Mitigation Awareness

Burp Suite's proxy and configuration are generally invisible to the target application at the network layer. However, defenders may detect:

- The default Burp user-agent string if not changed (configure match-and-replace rules to use a realistic UA)
- Unusual request timing patterns from manual testing
- TLS fingerprinting (JA3/JA4) may identify Burp's Java-based TLS stack; use the embedded browser for more realistic fingerprints
- CA certificate artifacts on managed endpoints during internal assessments

## Cross-References

- [Proxy and Intercept](proxy-and-intercept.md)
- [Extensions Ecosystem](extensions-ecosystem.md)
- [Macros and Session Handling](macros-and-session-handling.md)
- [Automation and CI](automation-and-ci.md)
- [Content Discovery](../02-reconnaissance/content-discovery.md)

## References

- PortSwigger — Burp Suite Documentation: https://portswigger.net/burp/documentation
- PortSwigger — Getting Started: https://portswigger.net/burp/documentation/desktop/getting-started
- PortSwigger — Proxy Configuration: https://portswigger.net/burp/documentation/desktop/settings/network/connections
- PortSwigger — TLS Settings: https://portswigger.net/burp/documentation/desktop/settings/network/tls
