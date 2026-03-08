# Token Predictability Analysis

> **OWASP Mapping:** WSTG-CRYP-04 — Testing for Weak Cryptography
> **OWASP Top 10:** A02:2021 — Cryptographic Failures
> **CWE:** CWE-330 (Use of Insufficiently Random Values)
> **Detection Risk:** Low
> **Impact Risk:** High

---

## Strategic Overview

Tokens are the currency of web application security. Session identifiers, CSRF tokens, password reset tokens, API keys, and authentication codes all depend on unpredictability for their security guarantees. If an attacker can predict the next token value or derive the generation algorithm, they can hijack sessions, bypass CSRF protections, take over accounts through password reset, or gain unauthorized API access.

Token predictability testing combines automated statistical analysis with manual pattern recognition. Burp Suite's Sequencer is the primary tool, providing character-level and bit-level entropy analysis backed by FIPS 140-2 statistical tests. However, understanding what the numbers mean and recognizing patterns that statistical tests might miss (such as time-based derivation) requires manual analysis as well.

## Technical Deep-Dive

### Session Token Entropy Analysis Methodology

A structured approach to token analysis:

1. **Collection** — Gather a large sample of tokens from the same generation mechanism.
2. **Visual inspection** — Look for obvious patterns: sequential portions, timestamps, fixed prefixes.
3. **Decoding** — Base64-decode, URL-decode, or hex-decode tokens to examine raw values.
4. **Statistical analysis** — Use Burp Sequencer or custom scripts for entropy measurement.
5. **Correlation analysis** — Check if tokens correlate with time, user ID, IP address, or other inputs.
6. **Prediction attempt** — If a pattern is found, attempt to predict future tokens.

**Minimum entropy requirement:** Session tokens should have at least 64 bits of entropy (OWASP recommendation). This means the token space should contain at least 2^64 possible values, and generation should use a CSPRNG.

### Burp Sequencer Deep-Dive

Burp Sequencer is the primary tool for token randomness analysis. It performs multiple statistical tests and provides both summary and detailed results.

#### Live Capture Configuration

1. Identify the request that generates a new token (e.g., login endpoint returning a `Set-Cookie` header).
2. Right-click the request in HTTP History and select "Send to Sequencer."
3. In the Sequencer tab, configure the token location:
   - **Cookie** — Select the specific cookie name.
   - **Form field** — Specify the parameter name.
   - **Custom location** — Define a regex or manual extraction rule for tokens in response bodies.
4. Click "Start live capture." Sequencer will repeatedly send the request and extract tokens.
5. Allow the capture to reach at least 100 tokens for initial analysis, with 20,000+ for comprehensive results.

#### Manual Token Loading

If tokens are collected through other means (scripted collection, log files, proxy history export):

1. Go to the Sequencer tab and select "Manual load."
2. Paste tokens one per line.
3. Click "Analyze now."

This is useful when tokens cannot be generated on demand (e.g., password reset tokens that require email retrieval) or when testing tokens collected from a different source.

#### Sample Size Requirements

| Sample Size | Analysis Quality | Use Case                            |
|-------------|-----------------|--------------------------------------|
| 100         | Minimal          | Quick check, initial indication      |
| 500         | Basic            | Identifies obvious weaknesses        |
| 5,000       | Good             | Reliable character-level analysis    |
| 20,000+     | Comprehensive    | Full bit-level analysis, FIPS tests  |

Sequencer provides a confidence indicator based on sample size. Results at low sample sizes should be treated as preliminary.

#### Character-Level Analysis

Sequencer analyzes the distribution of each character position across all collected tokens. For a well-randomized token:

- Each character position should show a roughly uniform distribution across its character set.
- The "effective entropy" per character position should approach the theoretical maximum for that character set (e.g., ~5.17 bits for base62 characters [a-zA-Z0-9]).
- Any character position with significantly lower entropy indicates a non-random component (counter, timestamp digit, fixed value).

**Interpreting the results:**
- Green bars indicate high entropy positions (good randomness).
- Red/orange bars indicate low entropy positions (predictable components).
- A token with high overall entropy but one low-entropy position may still be vulnerable if that position encodes exploitable information.

#### Bit-Level Analysis

Sequencer converts tokens to their binary representation and analyzes each bit position independently. This reveals:

- **Bit bias** — Whether each bit position is approximately 50% zero and 50% one.
- **Bit transitions** — Whether bit changes between consecutive tokens follow expected random patterns.
- **Compression test** — Whether the bit stream can be compressed (compressible data is not random).

**Interpreting results:**
- Each bit should show approximately 50/50 distribution (within statistical tolerance).
- Significant deviation from 50/50 at any bit position indicates non-randomness.
- Clustered low-entropy bit positions often correspond to timestamps or counters in the token.

#### FIPS 140-2 Statistical Tests

Sequencer applies a battery of FIPS 140-2 tests to the token bit stream:

| Test            | What It Measures                                           |
|-----------------|-----------------------------------------------------------|
| Monobit         | Overall proportion of 1s and 0s                            |
| Poker           | Distribution of 4-bit subsequences                         |
| Runs            | Lengths of consecutive identical bits                      |
| Long run        | Presence of runs longer than expected                      |
| Autocorrelation | Correlation between bit stream and shifted copies           |
| Serial          | Distribution of overlapping 2-bit patterns                 |

Each test produces a pass/fail result. Multiple failures across different tests strongly indicate insufficient randomness.

#### Overall Significance Level

Sequencer reports an overall significance level:

- **Above 5%** — Token randomness is considered acceptable. The higher the percentage, the better the randomness.
- **Between 1% and 5%** — Marginal; investigate further.
- **Below 1%** — Token generation has statistically significant non-randomness. This is a finding.

The result is expressed as "the probability that a perfectly random token generator would produce output as biased as the observed sample." A very low probability means the generator is almost certainly not random.

### CSRF Token Predictability

CSRF tokens must be unpredictable and tied to the user session. Test for:

- **Static CSRF tokens** — The token never changes across requests or sessions.
- **Shared CSRF tokens** — The same token is valid for different user sessions.
- **Predictable CSRF tokens** — Token derived from session ID or other known values (e.g., `CSRF = MD5(session_id)`).
- **Missing validation** — The server accepts any value or ignores the parameter entirely.

Collect CSRF tokens from multiple sessions (different user accounts, incognito windows) and compare. If any correlation exists with the session ID or other observable values, the CSRF protection is weakened.

### Password Reset Token Predictability

Password reset tokens are high-value targets because they grant account access. Test for:

1. **Sequential tokens** — Request multiple resets for different accounts in quick succession and check for sequential patterns.
2. **Time-based tokens** — If the token encodes a timestamp, an attacker who knows the approximate reset request time can narrow the search space.
3. **Short tokens** — Tokens shorter than 20 characters may have insufficient entropy for brute-force resistance.
4. **Token reuse** — Request two resets for the same account; check if the first token is invalidated.
5. **Long-lived tokens** — Tokens that remain valid for days or weeks increase the attack window.

```python
# Collect password reset tokens for analysis
import requests
import time

tokens = []
for i in range(100):
    resp = requests.post("https://target.com/reset", data={
        "email": "test@example.com"
    })
    # Extract token from email (requires email access) or response
    token = extract_token(resp)
    tokens.append((time.time(), token))
    time.sleep(0.5)

# Check for sequential patterns
for i in range(1, len(tokens)):
    t1, tok1 = tokens[i-1]
    t2, tok2 = tokens[i]
    # Compare tokens, look for incrementing values
    if tok1 and tok2:
        diff = int(tok2, 16) - int(tok1, 16) if all(c in '0123456789abcdef' for c in tok1.lower()) else None
        if diff is not None:
            print(f"Token difference: {diff}, Time gap: {t2-t1:.3f}s")
```

### API Key / Token Analysis

API keys and bearer tokens may have predictable components:

- **Prefix patterns** — Many platforms use identifiable prefixes (e.g., `sk_live_`, `AKIA`, `ghp_`). While not a vulnerability, prefixes aid in identifying token types during reconnaissance.
- **Embedded metadata** — Some tokens encode account IDs, timestamps, or scopes in base64 segments. Decode and examine.
- **Insufficient length** — Short API keys may be brute-forceable. Calculate the keyspace: a 16-character hex key has 2^64 possible values; a 6-character alphanumeric key has only ~2 billion.

### Time-Based Token Prediction

Some applications derive tokens from timestamps, making them predictable if the attacker knows the approximate generation time:

```python
# Detect timestamp-based tokens
import struct
from datetime import datetime

token_hex = "5f3e2c1a..."
token_bytes = bytes.fromhex(token_hex)

# Try interpreting first 4 bytes as Unix timestamp
possible_ts = struct.unpack(">I", token_bytes[:4])[0]
dt = datetime.utcfromtimestamp(possible_ts)
print(f"Possible timestamp: {dt}")

# Try interpreting first 8 bytes as millisecond timestamp
possible_ms = struct.unpack(">Q", token_bytes[:8])[0]
dt_ms = datetime.utcfromtimestamp(possible_ms / 1000)
print(f"Possible ms timestamp: {dt_ms}")
```

If the decoded timestamp falls near the time the token was generated, the token likely incorporates a time component. This dramatically reduces the brute-force space to the randomness of the remaining bytes.

### Sequential Token Detection

Sequential tokens increment by a fixed value (usually 1) between issuances. Testing:

1. Request two tokens in quick succession.
2. Decode both tokens to numeric values.
3. Calculate the difference. If it is consistently small (1-10), tokens are sequential.
4. Verify by requesting a third token and confirming the increment pattern.

Even tokens that appear random may contain a sequential component buried within. Decode, split into segments, and analyze each segment independently.

### Custom Analysis with Python

When Burp Sequencer is insufficient or tokens require specialized decoding:

```python
import math
from collections import Counter

def calculate_entropy(tokens):
    """Calculate Shannon entropy per character position."""
    if not tokens:
        return []

    token_len = len(tokens[0])
    entropies = []

    for pos in range(token_len):
        chars = [t[pos] for t in tokens if len(t) > pos]
        freq = Counter(chars)
        total = len(chars)

        entropy = 0
        for count in freq.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)

        entropies.append(entropy)

    return entropies

def analyze_tokens(tokens):
    """Comprehensive token analysis."""
    print(f"Sample size: {len(tokens)}")
    print(f"Token length: {len(tokens[0])}")
    print(f"Unique tokens: {len(set(tokens))}")

    if len(set(tokens)) < len(tokens):
        print("WARNING: Duplicate tokens detected!")

    entropies = calculate_entropy(tokens)
    total_entropy = sum(entropies)
    print(f"Total Shannon entropy: {total_entropy:.2f} bits")
    print(f"Min position entropy: {min(entropies):.2f} bits")

    for i, e in enumerate(entropies):
        if e < 2.0:
            print(f"  LOW ENTROPY at position {i}: {e:.2f} bits")
```

## Detection & Mitigation Awareness

Token analysis is a passive activity. The tester collects tokens that are already being generated during normal application use. The only detectable activity is the volume of requests needed to build a sample set (hundreds to thousands of login or token-generation requests).

**Defender indicators:**
- Anomalous volume of login requests from a single source in a short timeframe.
- Repeated password reset requests for the same or multiple accounts.
- High rate of API key generation requests.

**Mitigation recommendations:**
- Use the language platform's CSPRNG for all token generation.
- Ensure session tokens have at least 128 bits of entropy.
- Invalidate previous tokens when new ones are issued (password reset).
- Set short expiration windows for sensitive tokens (password reset: 1 hour maximum).
- Bind tokens to additional context (IP address, user agent) where appropriate.

## Cross-References

- [Session Management](../04-authentication-attacks/session-management.md) — Session token handling and lifecycle
- [Password Reset Flaws](../04-authentication-attacks/password-reset-flaws.md) — Password reset token vulnerabilities
- [Burp Sequencer](../01-burp-suite-fundamentals/sequencer.md) — Detailed Sequencer tool usage

## References

- OWASP WSTG: Testing for Weak Cryptography (WSTG-CRYP-04)
- OWASP Session Management Cheat Sheet
- NIST SP 800-90A: Recommendation for Random Number Generation Using Deterministic Random Bit Generators
- FIPS 140-2: Security Requirements for Cryptographic Modules
- Burp Suite Sequencer Documentation: https://portswigger.net/burp/documentation/desktop/tools/sequencer
- CWE-330: Use of Insufficiently Random Values
