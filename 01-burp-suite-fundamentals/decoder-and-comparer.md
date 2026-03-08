# Decoder and Comparer

> **OWASP Mapping:** Tooling — supports multiple WSTG categories
> **Detection Risk:** N/A (offline tools, no network traffic)
> **Impact Risk:** N/A

---

## Strategic Overview

Decoder and Comparer are utility tools within Burp Suite that support the core testing workflow. Decoder handles encoding, decoding, and hashing operations essential for payload crafting and data analysis. Comparer performs visual diffs between two pieces of data, which is invaluable for identifying subtle differences in responses that indicate vulnerabilities.

These tools see less documentation than Proxy or Intruder but are used constantly during testing. The ability to quickly decode an opaque token, chain encoding transformations for WAF bypass payloads, or diff two responses to spot a blind injection indicator separates efficient testers from those who struggle with manual encoding and visual comparison.

## Technical Deep-Dive

### Decoder: Encoding and Decoding

**Accessing Decoder:**
- Tab in the main Burp window
- Right-click any selected text > Send to Decoder
- Works on request parameters, response values, cookies, headers, or any arbitrary text

**Supported encoding/decoding formats:**

| Format | Encode | Decode | Use Case |
|---|---|---|---|
| URL | Yes | Yes | Query parameters, POST bodies |
| HTML | Yes | Yes | Entity-encoded content in responses |
| Base64 | Yes | Yes | Authorization headers, tokens, API payloads |
| ASCII hex | Yes | Yes | Binary data representation |
| Gzip | Yes | Yes | Compressed response bodies |
| Octal | Yes | Yes | Alternative encoding for payloads |
| Binary | Yes | Yes | Bit-level analysis |
| UTF-8 | Yes | Yes | Unicode character handling |

### Encoding and Decoding Chains

Decoder's power lies in chaining multiple transformations. Each operation's output feeds the next.

**Chaining workflow:**
1. Paste or send input text to Decoder
2. Select the first transformation (e.g., "Decode as Base64")
3. The result appears in the output panel
4. Apply a second transformation to the output (e.g., "Decode as URL")
5. Continue chaining as needed

**Common chains:**

**Decoding an obfuscated token:**
```
eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.xxx
  -> Base64 decode -> reveals JSON: {"alg":"HS256"}.{"user":"admin"}
```

**Crafting a double-encoded XSS payload:**
```
<script>alert(1)</script>
  -> URL encode -> %3Cscript%3Ealert(1)%3C/script%3E
  -> URL encode again -> %253Cscript%253Ealert(1)%253C%252Fscript%253E
```

**Decoding a base64-encoded, URL-encoded parameter:**
```
JTNDc2NyaXB0JTNFYWxlcnQoMSklM0MlMkZzY3JpcHQlM0U=
  -> Base64 decode -> %3Cscript%3Ealert(1)%3C%2Fscript%3E
  -> URL decode -> <script>alert(1)</script>
```

### Smart Decode

The "Smart decode" feature attempts to automatically identify and decode encoded content.

**How it works:**
- Click "Smart decode" and Burp heuristically determines the encoding
- Recursively decodes through multiple layers
- Works well for standard encodings (Base64, URL encoding, HTML entities)
- May not handle custom or proprietary encoding schemes

**Limitations:**
- Cannot detect encryption (AES, DES, etc.) — those require keys
- May misidentify encoding for ambiguous strings
- Does not handle encoding with custom alphabets (modified Base64)
- For complex cases, manual decoding is more reliable

### Hash Recognition and Generation

**Hash generation:**
- Decoder can compute hashes of input data
- Supported algorithms: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512
- Useful for testing: generate the expected hash of a known value and compare with the application's output

**Hash recognition:**
- While Decoder itself does not auto-identify hash types, hash format gives strong hints:
  - 32 hex characters: likely MD5
  - 40 hex characters: likely SHA-1
  - 64 hex characters: likely SHA-256
- Use external tools (hash-identifier, hashid) for ambiguous cases
- Knowledge of common hash formats helps during manual testing when encountering opaque values in parameters or database dumps

### Manual Encoding for Payload Crafting

**WAF bypass encoding:**
- Double URL encoding: encode the payload, then encode the percent signs
- Mixed encoding: combine URL encoding with HTML entities
- Unicode encoding: `\u003c` for `<`, useful against JSON parsers
- Hex encoding: `\x3c` for `<` in some contexts

**Payload crafting workflow:**
1. Write the raw payload in Decoder
2. Apply the encoding required by the injection context
3. Test in Repeater
4. If blocked by WAF, return to Decoder and add another encoding layer
5. Iterate until the payload passes the filter and executes

**SQL injection encoding examples:**
```
' OR 1=1--
  -> URL encode: %27%20OR%201%3D1--
  -> Double URL encode: %2527%2520OR%25201%253D1--
  -> Hex (MySQL): 0x27204f5220313d312d2d
```

**XSS encoding examples:**
```
<img src=x onerror=alert(1)>
  -> HTML entities: &lt;img src=x onerror=alert(1)&gt;
  -> JavaScript Unicode: \u003cimg src=x onerror=alert(1)\u003e
  -> Mixed: %3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E
```

### Comparer: Visual Diff

**Accessing Comparer:**
- Right-click any request or response > Send to Comparer
- Paste text directly into Comparer panels
- Drag items from other Burp tools

**Diff modes:**
- **Words:** Highlights differences at the word level; best for text content
- **Bytes:** Highlights differences at the byte level; useful for binary content or subtle single-character changes

**Diff visualization:**
- Deleted content highlighted in one color
- Added content highlighted in another
- Synchronized scrolling between the two panels
- Modified regions are clearly marked and navigable

### Use Case: Blind Injection Detection via Response Comparison

Blind injection vulnerabilities produce no visible error messages. Instead, the application's behavior differs subtly between true and false conditions. Comparer makes these differences visible.

**Boolean-based blind SQL injection workflow:**
1. Send the normal request to Repeater, capture the response
2. Send the same request with `' AND 1=1--` appended, capture the response
3. Send the same request with `' AND 1=2--` appended, capture the response
4. Send responses 1 and 2 to Comparer — should be identical (true condition matches normal)
5. Send responses 1 and 3 to Comparer — differences indicate the injected condition affects the query
6. The specific differences reveal what the application changes based on the boolean result

**Other blind injection patterns:**
- Compare responses for time-based injection (note: Comparer shows content, not timing; use Repeater's timer for timing analysis)
- Compare responses for blind XSS where output differs based on execution
- Compare error responses vs success responses to map application logic

### Use Case: Authorization Response Comparison

**Identifying authorization bypass:**
1. Capture the response to an authorized request (as admin)
2. Capture the response to the same request as a lower-privileged user
3. Send both responses to Comparer
4. If responses are identical or nearly identical, the authorization check may be missing
5. Small differences (user-specific data) are expected; missing content blocks indicate proper authorization
6. Focus on: response body content, status codes, response headers (especially redirects)

**Horizontal privilege escalation detection:**
- Compare response for user A accessing their own data vs user B's data
- If responses are identical in structure but differ only in data content (showing user B's information), the application is vulnerable to IDOR
- Look for personal data fields that should only be visible to the data owner

**Vertical privilege escalation detection:**
- Compare admin panel response as admin vs as regular user
- A proper access control returns 403/401 for the regular user
- If the response is 200 with the same admin content, vertical privilege escalation is confirmed

### Advanced Comparer Techniques

**Comparing across test iterations:**
- Save baseline responses early in testing
- After application changes or patches, retest and compare against baselines
- Identify what the developer changed in response to your findings

**Comparing responses from different environments:**
- Staging vs production to identify environment-specific configurations
- Different geographic regions to detect CDN or localization differences

**Response diffing for content discovery:**
- Compare 404 responses for existing vs non-existing resources
- Some applications return different "not found" pages based on resource type or path depth
- These differences can reveal hidden functionality or directory structures

## Detection & Mitigation Awareness

Decoder and Comparer are purely local tools that process data offline. They generate no network traffic and leave no footprint on the target application. The requests used to generate data for these tools (e.g., Repeater requests for Comparer input) are the observable events, not the Decoder/Comparer operations themselves.

From a defensive perspective:
- Encoding transformations applied in Decoder are used to craft payloads that bypass WAF rules; WAF engineers should test against multi-layered encoding
- Response comparison techniques highlight the importance of consistent error handling — applications should return identical responses for valid and invalid users during authentication to prevent enumeration

## Cross-References

- [Repeater](repeater.md) — primary source of requests/responses for Comparer
- [Intruder](intruder.md) — payload encoding in Intruder vs Decoder
- [Encoding Bypass Techniques](../13-waf-and-filter-evasion/encoding-bypass.md)
- [Blind SQL Injection](../05-injection/sql-injection.md)
- [Authorization Testing](../04-authorization/idor-testing.md)
- [Extensions Ecosystem](extensions-ecosystem.md) — Hackvertor for advanced encoding

## References

- PortSwigger — Decoder Documentation: https://portswigger.net/burp/documentation/desktop/tools/decoder
- PortSwigger — Comparer Documentation: https://portswigger.net/burp/documentation/desktop/tools/comparer
- PortSwigger — Encoding and Decoding: https://portswigger.net/burp/documentation/desktop/tools/decoder/encoding
- OWASP — Input Validation Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html
