# Macros and Session Handling

> **OWASP Mapping:** WSTG-SESS-01 (Session Management Schema), WSTG-SESS-02 (Cookie Attributes)
> **Detection Risk:** Low (macros generate normal-looking authentication traffic)
> **Impact Risk:** N/A

---

## Strategic Overview

Session handling is one of Burp Suite's most powerful and underutilized features. Modern web applications use complex authentication flows involving multi-step logins, CSRF tokens, short-lived session cookies, and multi-factor authentication. Without proper session handling configuration, automated tools like Scanner and Intruder lose their authenticated session mid-test, producing incomplete results or false negatives.

Macros record sequences of requests that Burp replays automatically to maintain session state. Session handling rules define when and how Burp validates sessions, re-authenticates, and extracts tokens. Together, they enable fully automated testing of applications that would otherwise require constant manual re-authentication.

## Technical Deep-Dive

### Session Handling Rules Overview

Session handling rules are configured in Settings > Sessions > Session handling rules.

**Rule structure:**
- **Scope:** Which Burp tools the rule applies to (Scanner, Intruder, Repeater, etc.) and which URLs trigger the rule
- **Rule actions:** What Burp does when the rule triggers (validate session, run macro, use cookies from cookie jar, etc.)

**Rule evaluation order:**
- Rules are evaluated top-to-bottom for each outgoing request
- First matching rule's actions are executed
- Multiple rules can apply if their scopes overlap; rule ordering matters
- More specific rules should be placed above more general rules

**Built-in rule actions:**
- **Use cookies from Burp's cookie jar:** Automatically add stored cookies to outgoing requests
- **Check session is valid:** Verify the current session by issuing a test request and checking the response
- **Run a macro:** Execute a recorded sequence of requests
- **Prompt for in-browser session recovery:** Ask the tester to re-authenticate manually in the browser

### Creating Macros

Macros record HTTP request sequences for automated replay.

**Recording a macro:**
1. Settings > Sessions > Macros > Add
2. Select requests from the proxy history that constitute the login (or other) sequence
3. Burp records the requests in order
4. Configure parameter handling for each request in the sequence

**Login macro example (simple form login):**
1. GET `/login` — retrieves the login page and CSRF token
2. POST `/login` — submits credentials with CSRF token
3. GET `/dashboard` — confirms successful login

**Multi-step login macro:**
1. GET `/login` — initial page
2. POST `/login/step1` — submit username
3. POST `/login/step2` — submit password
4. POST `/login/mfa` — submit MFA code (if static test MFA)
5. GET `/home` — confirm authentication

**Macro configuration options:**
- Tolerate URL differences (e.g., URL contains session-specific path components)
- Custom parameter handling per request within the macro
- Cookie handling within the macro sequence

### Token Extraction from Macro Responses

Many applications generate per-request tokens (CSRF, nonce, anti-replay) that must be extracted from one response and included in the next request.

**Configuring token extraction:**
1. Within the macro editor, select the request whose response contains the token
2. Click "Configure item" on that request
3. Under "Parameter handling," define custom parameter values
4. Specify "Derive from prior response" and define the extraction:
   - Start and end delimiters for the token in the response HTML/JSON
   - Or regex-based extraction
5. Map the extracted value to the parameter in the subsequent request

**Example: CSRF token flow:**
- Request 1 response contains: `<input type="hidden" name="csrf_token" value="abc123">`
- Configure extraction: start after `name="csrf_token" value="`, end before `"`
- Map extracted value to the `csrf_token` parameter in Request 2

**Token extraction tips:**
- Test the extraction in the macro editor before deploying; Burp shows the extracted value
- If the token appears in multiple places, use the most reliable extraction point (form fields over headers, specific elements over generic patterns)
- For JSON responses, extract from JSON structure: `"csrfToken":"` as start delimiter, `"` as end delimiter

### Cookie Jar Management

Burp maintains a cookie jar that stores cookies from proxied traffic and macro responses.

**Cookie jar behavior:**
- Cookies are automatically updated from proxy traffic and macro responses
- The cookie jar is shared across all Burp tools
- Session handling rules can instruct tools to use cookies from the jar

**Cookie jar configuration:**
- Settings > Sessions > Cookie jar
- View, edit, and delete stored cookies
- Configure which tools update the cookie jar (Proxy, Scanner, Intruder, Repeater, Extensions)

**Common issues:**
- Multiple sessions overwriting each other: use session handling rules with specific scopes to prevent cross-contamination
- Expired cookies persisting: clear the cookie jar or add session validation rules
- Cookie domain/path mismatches: ensure the cookie jar's cookies match the request URLs

### Multi-Step Authentication Maintenance

For applications with complex authentication:

**Pattern: Session validation + re-authentication macro:**
1. Create a session validation rule that checks if the current session is still active
2. If validation fails, run the login macro to re-authenticate
3. Extract the new session token from the macro response
4. Continue the original request with the fresh session

**Session validation configuration:**
- Define a "check URL" (e.g., `/api/me` or `/dashboard`)
- Define what a valid session response looks like:
  - Response contains specific string ("Welcome", username)
  - Response does not contain specific string ("Login", "Unauthorized")
  - Status code check (200 = valid, 302/401 = expired)

**Validation frequency:**
- Validate before every request (most reliable, highest overhead)
- Validate every N requests (good balance)
- Validate only when a failed response is detected (lowest overhead, may miss some issues)

### Handling CSRF Tokens Automatically

**Single-page CSRF token pattern:**
- Application generates a CSRF token on each page load
- Every form submission must include the current CSRF token
- Without automation, every Intruder payload or Scanner request fails due to invalid CSRF

**Solution using session handling rules:**

1. **Create a macro** that fetches a fresh page containing the CSRF token:
   - Record: GET `/form-page` (or whatever page generates the token)
   - Configure token extraction from the response

2. **Create a session handling rule:**
   - Scope: apply to Scanner, Intruder, Repeater (or specific URLs)
   - Action: "Run a macro" before each request
   - Select the CSRF-fetching macro
   - Under "Update current request with parameters matched from final macro response":
     - Select the CSRF parameter name
   - Option: "Update only the following parameters" and list the CSRF parameter name

3. **Test the configuration:**
   - Send a request to Repeater that requires a CSRF token
   - Verify the session handling rule replaces the token automatically
   - Check that the request succeeds with the fresh token

**Per-request vs per-session CSRF tokens:**
- Per-request tokens: the macro must run before every request (higher overhead)
- Per-session tokens: extract once and reuse until session expires
- Configure the validation interval accordingly

### Session Validation and Re-Authentication

**Robust session handling configuration:**

```
Rule 1: CSRF Token Update (highest priority)
  Scope: URLs containing /api/ (or wherever CSRF is needed)
  Tools: Scanner, Intruder, Repeater
  Actions:
    1. Run macro: GET /api/form (extract CSRF token)
    2. Update request with extracted CSRF token

Rule 2: Session Validation
  Scope: All in-scope URLs
  Tools: All
  Actions:
    1. Check session is valid (GET /api/me, look for "username" in response)
    2. If invalid: run login macro
    3. Update cookie jar with new session cookie

Rule 3: Cookie Jar
  Scope: All in-scope URLs
  Tools: All
  Actions:
    1. Use cookies from Burp's cookie jar
```

### Scope-Based Session Handling Rules

Different parts of the application may require different session handling.

**Multi-application testing:**
- Rule for `app1.example.com`: use credentials for App 1
- Rule for `app2.example.com`: use credentials for App 2
- Separate cookie jars (handled via scoping)

**Multi-role testing:**
- Rule for `/admin/*`: use admin session
- Rule for `/user/*`: use regular user session
- Useful when testing authorization by comparing admin and user access patterns

**Scope patterns:**
- URL prefix matching: `https://example.com/api/`
- Regex matching: `^https://.*\.example\.com/.*$`
- Named scope references: use Burp's target scope definitions

### Practical Example: Testing with Fresh CSRF Token Per Request

**Scenario:** E-commerce application generates a unique CSRF token for every form page. Testing the checkout process requires a valid CSRF token with each submission.

**Setup:**

1. **Record the CSRF macro:**
   - Select from proxy history: GET `/checkout`
   - Response contains: `<meta name="csrf-token" content="TOKEN_VALUE">`
   - Configure extraction: start `content="`, end `"`

2. **Create session handling rule:**
   - Name: "Checkout CSRF"
   - Scope: URL contains `/checkout`
   - Tools: Scanner, Intruder, Repeater
   - Action 1: Run macro (GET /checkout)
   - Action 2: Update parameter `csrf_token` from macro response

3. **Test in Repeater:**
   - Send a checkout POST with any CSRF value
   - Verify the rule replaces it with a fresh token
   - Confirm the request succeeds

4. **Use with Intruder:**
   - Set up an Intruder attack on a checkout parameter
   - The session handling rule automatically fetches a fresh CSRF token for each Intruder request
   - Note: this doubles the request count (one macro request per Intruder request)

### Practical Example: Complex Login Flow Maintenance

**Scenario:** Application has a 3-step login with email verification code, and sessions expire after 5 minutes of inactivity.

**Setup:**

1. **Record login macro:**
   - GET `/login` — fetch login page
   - POST `/login` — submit email (using a test account with a known code or bypassed MFA)
   - POST `/login/verify` — submit verification code
   - GET `/dashboard` — confirm login success

2. **Configure parameter derivation:**
   - Extract CSRF token from step 1 response for step 2
   - Extract session token from step 2 response for step 3
   - Extract final session cookie from step 3 response

3. **Create session validation rule:**
   - Validation URL: GET `/api/session-check`
   - Valid response: contains `"authenticated": true`
   - Invalid response: contains `"authenticated": false` or status 401
   - On invalid: run login macro

4. **Set validation interval:**
   - Run before every request (safe but slow)
   - Or run every 50 requests with invalid-response fallback

5. **Testing:**
   - Run Scanner against the application
   - Monitor the macro execution in the Extensions/Session tracer
   - Verify that authenticated scanning completes without session loss

## Detection & Mitigation Awareness

Session handling traffic appears as normal authentication activity:

- Login macros generate standard login requests indistinguishable from legitimate user activity
- CSRF token fetching appears as normal page loads
- The primary indicator is frequency: automated tools trigger macros much more frequently than human users
- Rate limiting on login endpoints may disrupt macro-based re-authentication
- Defenders may notice repeated identical login patterns (same credentials, same timing intervals)

**Tester considerations:**
- Ensure test account credentials are authorized for automated use
- Be aware that frequent re-authentication may trigger account lockout or security alerts
- Monitor for anti-automation measures that specifically target rapid login sequences

## Cross-References

- [Setup and Configuration](setup-and-configuration.md) — project and session settings
- [Scanner](scanner.md) — authenticated scanning configuration
- [Intruder](intruder.md) — maintaining sessions during attacks
- [Proxy and Intercept](proxy-and-intercept.md) — capturing macro requests
- [CSRF Testing](../06-csrf/csrf-testing.md)
- [Session Management Testing](../03-authentication/session-management.md)
- [Authentication Bypass](../03-authentication/authentication-bypass.md)

## References

- PortSwigger — Session Handling Rules: https://portswigger.net/burp/documentation/desktop/settings/sessions/session-handling-rules
- PortSwigger — Macros: https://portswigger.net/burp/documentation/desktop/settings/sessions/macros
- PortSwigger — Testing with Session Handling: https://portswigger.net/blog/handling-session-tokens
- PortSwigger — Cookie Jar: https://portswigger.net/burp/documentation/desktop/settings/sessions/cookie-jar
