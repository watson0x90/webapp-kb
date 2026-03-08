# Intruder

> **OWASP Mapping:** Tooling — supports multiple WSTG categories (WSTG-ATHN, WSTG-ATHZ, WSTG-INPV)
> **Detection Risk:** High (generates high request volume with attack patterns)
> **Impact Risk:** Medium to High (brute force may lock accounts; fuzzing may corrupt data)

---

## Strategic Overview

Burp Intruder automates customized attacks by inserting payloads into specified positions within HTTP requests. It is the primary tool for brute force, fuzzing, enumeration, and parameter manipulation at scale. Understanding the four attack types and when to apply each one is fundamental to efficient web application testing.

Intruder bridges the gap between manual testing (Repeater) and fully automated scanning. Where Repeater handles one request at a time, Intruder processes thousands of variations systematically. For scenarios requiring even higher throughput or more complex logic, Turbo Intruder (extension) provides Python-scriptable attack capabilities.

## Technical Deep-Dive

### Attack Types

Burp Intruder offers four attack types, each suited to different testing scenarios.

#### Sniper

**Mechanism:** Places payloads into one insertion point at a time. If multiple positions are marked, Sniper cycles through each position independently using the same payload set.

**Use cases:**
- Fuzzing a single parameter for injection vulnerabilities
- Testing one input field at a time while keeping others constant
- Directory and file brute forcing on URL paths
- Parameter value enumeration

**Example:** Testing a search field for XSS. Mark the search parameter value, provide an XSS payload list, and Sniper sends each payload to that single position.

**Request count:** Number of payloads multiplied by number of positions.

#### Battering Ram

**Mechanism:** Places the same payload into all marked positions simultaneously.

**Use cases:**
- Testing if the same value in multiple fields causes unexpected behavior
- CSRF token reuse testing (same token in header and body)
- Testing for reflection when input appears in multiple parameters

**Example:** An application accepts a username in both a query parameter and a JSON body field. Battering Ram inserts the same payload into both simultaneously.

**Request count:** Equal to the number of payloads (one request per payload).

#### Pitchfork

**Mechanism:** Uses multiple payload sets (one per position), iterating through them in parallel. Payload set 1 goes to position 1, payload set 2 goes to position 2, advancing together.

**Use cases:**
- Credential stuffing with username:password pairs
- Testing multiple related parameters that must correspond (e.g., user ID and email pairs)
- Correlated data testing where position values must match

**Example:** Credential stuffing attack with a list of usernames and a corresponding list of passwords. Position 1 gets username[0], position 2 gets password[0], then username[1]:password[1], and so on.

**Request count:** Equal to the length of the shortest payload set.

#### Cluster Bomb

**Mechanism:** Tests all combinations of payload sets across all positions. Every value from payload set 1 is combined with every value from payload set 2.

**Use cases:**
- Brute force login with all username/password combinations
- Testing all combinations of two or more parameters
- IDOR testing across multiple user identifiers

**Example:** Brute force login with 100 usernames and 1,000 passwords produces 100,000 requests (100 x 1,000).

**Request count:** Product of all payload set sizes. Warning: this grows exponentially with multiple positions and large payload sets.

### Payload Types

Burp provides numerous payload generation options.

**Simple list:**
- Manually entered values or loaded from a file
- Most commonly used payload type
- Load standard wordlists (SecLists, custom lists)
- Built-in lists for common values (directories, filenames, usernames)

**Numbers:**
- Sequential or random number generation
- Configure from, to, step, base (decimal, hex, octal)
- Useful for IDOR testing (increment user IDs), PIN brute force
- Supports min/max digit padding (e.g., 0001 through 9999)

**Dates:**
- Generate date strings in configurable formats
- Useful for testing date-based access controls or file enumeration

**Brute forcer:**
- Generates all permutations of a character set up to a specified length
- Character set and min/max length are configurable
- Use sparingly; produces enormous payload counts for lengths > 4

**Runtime file:**
- Reads payloads from a file line by line during the attack
- Lower memory footprint than loading the entire file into a simple list
- Essential for very large wordlists (millions of entries)

**Recursive grep:**
- Extracts payloads from the previous response using regex
- Enables chained attacks where output from one request feeds the next
- Useful for testing pagination tokens or sequential identifiers

**Other types:**
- **Null payloads:** Sends the request unchanged a specified number of times (useful for timing analysis)
- **Character frobber:** Modifies one character at a time to identify which characters cause different responses
- **Username generator:** Derives username variations from a name (jsmith, j.smith, smithj, etc.)
- **Copy other payload:** Mirrors another position's payload set
- **Extension generated:** Payloads from a Burp extension

### Payload Processing

Payload processing rules transform payloads before insertion. Multiple rules execute in sequence.

**Common processing rules:**
- **Add prefix/suffix:** Prepend or append fixed strings (e.g., add `admin_` prefix)
- **URL-encode:** Encode special characters for safe URL transmission
- **Base64-encode:** Wrap payloads in Base64 encoding
- **Hash:** MD5, SHA-1, SHA-256 hash of the payload
- **Match/replace:** Regex substitution within payloads
- **Encode/decode:** HTML entity encoding, Unicode encoding
- **Reverse substring:** Extract portions of the payload
- **Skip if matches:** Filter out payloads matching a regex

**Chaining processing rules:**
- Rules execute top to bottom
- Example chain for testing hashed password parameter:
  1. Simple list of passwords
  2. Hash (SHA-256)
  3. URL-encode

**Payload encoding:**
- Separate from processing rules; controls URL-encoding of the final payload
- By default, Burp URL-encodes characters that are unsafe in the insertion point context
- Disable for insertion points that should receive raw payloads (e.g., JSON body values)

### Response Analysis with Grep

Grep features extract and match patterns in responses, enabling automated result analysis.

**Grep - Match:**
- Define strings or regex to flag in responses
- Adds a column to the results table showing match/no match
- Example: match "Invalid username" vs "Invalid password" for username enumeration
- Example: match "admin" to find administrative content in responses

**Grep - Extract:**
- Extract specific values from responses using regex or start/end delimiters
- Adds a column showing the extracted value per response
- Example: extract CSRF tokens from responses
- Example: extract error messages for comparison
- Example: extract user data from API responses during IDOR testing

**Grep - Payloads:**
- Flags responses that contain the payload itself (reflection detection)
- Useful for XSS testing: if the payload is reflected, it may be injectable

### Resource Pool and Throttling

**Resource pools** control the rate and concurrency of Intruder attacks.

**Configuration:**
- Create named resource pools with specific settings
- Maximum concurrent requests (default: 10 for Pro; 1 for Community)
- Delay between requests in milliseconds
- Delay increment for progressive throttling

**Throttling strategies:**
- **Production systems:** 1-5 concurrent requests, 500-1000ms delay to avoid disruption
- **Test environments:** Maximum concurrency, no delay for speed
- **Account lockout avoidance:** Low concurrency with delays; consider rotating across multiple accounts
- **WAF evasion:** Variable delays (random or incremental) to avoid rate-based blocking

**Community Edition limitation:** Intruder is throttled to approximately 1 request per second, making brute force attacks impractical. Turbo Intruder extension bypasses this limitation.

### Practical Examples

#### Username Enumeration

**Scenario:** Login form returns different messages for valid vs invalid usernames.

1. Capture a login POST request, send to Intruder
2. Mark the username parameter as the insertion point
3. Attack type: Sniper
4. Payload: username wordlist (e.g., SecLists `top-usernames-shortlist.txt`)
5. Grep - Match: configure for both error messages ("Invalid username", "Wrong password")
6. Run the attack; sort results by the grep match column
7. Valid usernames will have a different response pattern

#### Brute Force Login

**Scenario:** Brute force valid credentials after enumerating usernames.

1. Mark both username and password insertion points
2. For credential stuffing: Pitchfork with correlated lists
3. For full brute force: Cluster Bomb with username list and password list
4. Grep - Match: "Welcome", "Dashboard", "Login failed"
5. Grep - Extract: response length and status code differences
6. Monitor for account lockout indicators
7. Successful logins typically show redirects (302), different response lengths, or session cookie issuance

#### IDOR Testing

**Scenario:** API endpoint returns user data based on a numeric user ID.

1. Capture request: `GET /api/users/1234/profile`
2. Mark the user ID (`1234`) as insertion point
3. Attack type: Sniper
4. Payload: Numbers (from 1 to 10000, step 1)
5. Grep - Extract: extract username or email fields from JSON responses
6. Compare response sizes; unauthorized access returns data while denied access returns errors
7. Look for responses with 200 status codes containing other users' data

#### Parameter Fuzzing

**Scenario:** Fuzz a search parameter for SQL injection.

1. Mark the search parameter value
2. Payload: SQL injection wordlist
3. Grep - Match: SQL error strings ("syntax error", "ORA-", "MySQL", "ODBC")
4. Sort by response length and status code to identify anomalies
5. Follow up on anomalies in Repeater for manual verification

### Intruder vs Turbo Intruder

| Feature | Intruder | Turbo Intruder |
|---|---|---|
| Speed (Pro) | ~100-200 req/s | 10,000+ req/s |
| Configuration | GUI-based | Python scripted |
| Attack logic | 4 fixed types | Arbitrary logic |
| Learning curve | Low | Medium |
| Race conditions | Not suitable | Purpose-built |
| Pipeline attacks | No | Yes (HTTP/1, HTTP/2) |
| Conditional logic | Limited (grep) | Full Python control |

**When to use Turbo Intruder:**
- Race condition testing (single-packet attack)
- High-speed brute force with custom logic
- Attacks requiring conditional branching based on responses
- HTTP/2 request smuggling or desync attacks
- When Intruder is too slow or too rigid

## Detection & Mitigation Awareness

Intruder attacks are highly visible to defenders:

- **Request volume:** Hundreds to millions of requests from a single IP in a short period
- **Pattern recognition:** Sequential parameter values, known payload strings in parameters
- **Failed authentication spikes:** Brute force attacks generate login failure log entries
- **WAF rules:** Attack payloads trigger WAF signatures; rate limiting blocks high-volume sources
- **Account lockout:** Brute force triggers lockout mechanisms, which may alert the security team

**OPSEC considerations:**
- Use realistic User-Agent strings
- Distribute attacks over time with throttling
- Rotate source IPs if possible (with explicit authorization)
- Be aware of account lockout thresholds before brute forcing

## Cross-References

- [Repeater](repeater.md)
- [Proxy and Intercept](proxy-and-intercept.md)
- [Extensions Ecosystem](extensions-ecosystem.md) — Turbo Intruder
- [Macros and Session Handling](macros-and-session-handling.md) — maintaining auth during attacks
- [Authentication Testing](../03-authentication/brute-force-attacks.md)
- [Authorization Testing](../04-authorization/idor-testing.md)
- [Turbo Intruder and High-Speed Fuzzing](../../16-fuzzing-methodology/turbo-intruder-and-high-speed.md) -- Turbo Intruder scripting for advanced fuzzing workflows

## References

- PortSwigger — Intruder Documentation: https://portswigger.net/burp/documentation/desktop/tools/intruder
- PortSwigger — Intruder Attack Types: https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/attack-type
- PortSwigger — Payload Types: https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/payload-types
- PortSwigger — Turbo Intruder: https://portswigger.net/bappstore/9abfe09175316e6b8f27bb4790a6e885
- SecLists — Fuzzing Wordlists: https://github.com/danielmiessler/SecLists
