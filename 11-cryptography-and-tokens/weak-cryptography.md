# Weak Cryptography Identification

> **OWASP Mapping:** WSTG-CRYP-03 — Testing for Sensitive Data Sent via Unencrypted Channels
> **OWASP Top 10:** A02:2021 — Cryptographic Failures
> **CWE:** CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
> **Detection Risk:** Low
> **Impact Risk:** High

---

## Strategic Overview

Web applications routinely implement cryptography for password storage, session management, data protection, and integrity verification. When developers choose weak algorithms, misuse strong ones, or implement custom cryptographic schemes, the resulting vulnerabilities can compromise entire data stores. Unlike many web vulnerabilities that require specific preconditions, weak cryptography failures often enable offline attacks that proceed without any further interaction with the target application.

The most common mistakes fall into predictable categories: using hashing algorithms designed for speed rather than password storage, employing ECB mode which leaks data patterns, reusing initialization vectors, hardcoding keys in source code, and confusing encoding with encryption. Identifying these weaknesses requires understanding both the cryptographic primitives and the patterns they produce in application behavior.

## Technical Deep-Dive

### Weak Hashing Algorithms

**For password storage, the following are insufficient:**

| Algorithm | Problem                                    | Crack Rate (modern GPU) |
|-----------|--------------------------------------------|-------------------------|
| MD5       | Collision attacks, designed for speed       | ~50 billion/sec         |
| SHA-1     | Collision attacks (SHAttered, 2017)         | ~15 billion/sec         |
| SHA-256   | Not a password hash; no salt, no iterations | ~5 billion/sec          |
| Unsalted  | Enables rainbow table attacks               | Instant lookup          |

**Acceptable password hashing algorithms:**
- **bcrypt** — Adaptive cost factor, 72-byte input limit.
- **scrypt** — Memory-hard, resistant to ASIC/GPU attacks.
- **Argon2id** — Winner of the Password Hashing Competition; memory-hard with side-channel resistance.
- **PBKDF2-HMAC-SHA256** — Acceptable with 600,000+ iterations (OWASP 2023 recommendation).

**Detection during testing:**
- Register an account, then check if the password hash is visible in responses, cookies, or local storage.
- If the application exposes hash values (e.g., via API, database dump, error messages), identify the algorithm by format:
  - `$2b$` or `$2a$` prefix = bcrypt
  - `$argon2id$` prefix = Argon2
  - 32 hex characters = likely MD5
  - 40 hex characters = likely SHA-1
  - 64 hex characters = likely SHA-256

```bash
# Identify hash type
hash-identifier
# Or use hashcat's built-in detection
hashcat --identify hash.txt
```

### ECB Mode Detection

Electronic Codebook (ECB) mode encrypts each block independently with the same key. Identical plaintext blocks produce identical ciphertext blocks, leaking data patterns.

**Detection techniques:**

1. **Repeated ciphertext blocks** — Capture encrypted cookies or tokens and look for repeating 16-byte (AES) or 8-byte (DES/3DES) blocks in the hex or base64-decoded output.
2. **Cookie manipulation** — If an encrypted cookie contains user profile data, change one field (e.g., username) and observe whether only specific blocks change while others remain identical.
3. **Chosen plaintext** — If you can control part of the encrypted input (e.g., a profile field), submit repeating patterns like `AAAAAAAAAAAAAAAA` and check for repeated ciphertext blocks.

```python
# ECB detection: check for repeated 16-byte blocks
import base64

cookie = "encrypted_cookie_value_here"
raw = base64.b64decode(cookie)
blocks = [raw[i:i+16] for i in range(0, len(raw), 16)]
duplicates = len(blocks) - len(set(blocks))
if duplicates > 0:
    print(f"ECB mode detected: {duplicates} repeated blocks")
```

### Predictable IV Detection

Initialization vectors (IVs) must be unique and unpredictable for CBC mode. Predictable IVs enable chosen-plaintext attacks (the basis of BEAST against TLS 1.0).

**Testing approach:**
1. Collect multiple encrypted values (cookies, tokens) from successive requests.
2. Decode and extract the first block (typically the IV for CBC mode).
3. Check for sequential patterns, timestamp-based IVs, or constant IVs.

A constant IV means identical plaintexts always produce identical ciphertexts, functionally equivalent to ECB for the first block.

### Hardcoded Encryption Keys

Search client-side code and configuration files for embedded cryptographic keys:

```javascript
// Common patterns in JavaScript
var key = "MySecretKey12345";
var secretKey = CryptoJS.enc.Hex.parse("0123456789abcdef");
AES.encrypt(data, "hardcoded-password");
```

**Locations to check:**
- JavaScript source files and webpack bundles
- Mobile application packages (APK/IPA decompilation)
- Configuration files exposed via path traversal or misconfiguration
- Environment variable defaults in Dockerfiles or docker-compose.yml
- Client-side Web Crypto API usage with embedded key material

### Padding Oracle Attacks

When a server reveals whether CBC-mode decryption produced valid padding (PKCS#7), an attacker can decrypt ciphertext without knowing the key by manipulating individual bytes and observing the server's response.

**Prerequisites:**
- Application uses CBC-mode encryption (AES-CBC, DES-CBC).
- Different error responses for invalid padding vs. invalid data after correct decryption.
- The attacker can modify and resubmit ciphertext (e.g., encrypted cookie, parameter).

**Identifying padding oracles:**
1. Submit a valid encrypted value — note the normal response.
2. Flip the last byte of the ciphertext — observe the response.
3. Flip a byte in the middle of the ciphertext — observe the response.
4. If steps 2 and 3 produce different error codes, messages, or timing, a padding oracle likely exists.

```bash
# PadBuster automated exploitation
padbuster http://target.com/app?data=ENCRYPTED_VALUE ENCRYPTED_VALUE 16 \
  -encoding 0 -error "Invalid padding"

# Decrypt the ciphertext
padbuster http://target.com/app?data=ENCRYPTED_VALUE ENCRYPTED_VALUE 16 \
  -encoding 0 -error "Invalid padding" -plaintext "user=admin"
```

**Response differentiators that indicate a padding oracle:**
- HTTP status codes (500 vs. 200, 403 vs. 500)
- Error message content differences
- Response length variations
- Response time differences (timing oracle)

### Insecure Random Number Generation

**Weak (predictable) generators found in web applications:**

| Language    | Weak Function              | Secure Alternative                       |
|-------------|---------------------------|------------------------------------------|
| JavaScript  | `Math.random()`           | `crypto.getRandomValues()`, `crypto.randomUUID()` |
| Python      | `random.random()`         | `secrets.token_hex()`, `os.urandom()`    |
| Java        | `java.util.Random()`      | `java.security.SecureRandom()`           |
| PHP         | `rand()`, `mt_rand()`     | `random_bytes()`, `random_int()`         |
| C#          | `System.Random()`         | `System.Security.Cryptography.RandomNumberGenerator` |

**Testing approach:**
- Review client-side JavaScript for `Math.random()` used in security-sensitive contexts (token generation, nonces).
- Collect multiple tokens and analyze with Burp Sequencer for statistical randomness.
- If the application is open source, audit the server-side PRNG usage.

### Weak Key Derivation

Password-based key derivation must use a dedicated KDF with adequate parameters:

- **No salt** — Enables precomputation attacks across all users.
- **Low iteration count** — PBKDF2 with 1,000 iterations is trivially brute-forced; OWASP recommends 600,000 for PBKDF2-HMAC-SHA256.
- **Single-round hashing** — `AES_key = SHA256(password)` provides no brute-force resistance beyond the hash speed.
- **Short derived keys** — Using only part of the hash output reduces the effective key space.

### Custom / Proprietary Cryptography

Any application that implements its own encryption scheme rather than using established libraries is almost certainly vulnerable. Look for:

- XOR-based "encryption" with short or reused keys.
- Character substitution or transposition ciphers.
- Custom block cipher modes or padding schemes.
- Obfuscation marketed as encryption.

**Detection clues:**
- Encrypted values that have the same length as the plaintext (XOR, stream cipher without authentication).
- Encrypted values where changing one character of input changes exactly one character of output (substitution or XOR).
- No authentication tag or MAC accompanying the ciphertext (no integrity protection).

### Base64 is Not Encryption

A remarkably common finding: developers "encrypt" sensitive data by base64-encoding it. This provides zero confidentiality.

**Quick test:** Decode any base64-encoded cookie, parameter, or token. If it reveals plaintext data (usernames, roles, timestamps), the application confuses encoding with encryption.

```bash
echo "dXNlcj1hZG1pbiZyb2xlPXN1cGVydXNlcg==" | base64 -d
# Output: user=admin&role=superuser
```

### Burp Suite Techniques

- **Response analysis** — Search HTTP history for patterns indicating weak crypto: hash-length values in responses, base64-encoded data in cookies, ECB-patterned ciphertext.
- **Sequencer** — Analyze randomness of any token or encrypted value that changes per request. Low entropy indicates weak PRNG or deterministic generation.
- **Intruder** — Automate padding oracle testing by iterating through byte values and matching response differences.
- **Scanner** — Burp's active scanner checks for padding oracle, weak ciphers (in TLS), and insecure cookie attributes.

### Cryptographic Downgrade Attacks

Some applications support multiple cryptographic configurations and allow the client to influence the selection. Test for:

- **Algorithm negotiation** — If an API accepts a parameter specifying the hash or encryption algorithm (common in JWT `alg` headers), attempt to downgrade to a weaker algorithm.
- **Version rollback** — Older API versions may use weaker cryptography. Test whether deprecated API endpoints remain accessible.
- **Feature flags** — Some applications allow disabling encryption or integrity checks for "compatibility" through configuration options exposed to users or administrators.

### Timing Side Channels

Cryptographic implementations may leak information through response timing:

- **String comparison timing** — If HMAC verification uses byte-by-byte comparison instead of constant-time comparison, an attacker can determine the correct HMAC one byte at a time by measuring response times.
- **Decryption timing** — Variations in decryption time can reveal whether padding is valid (a form of padding oracle).
- **Hash computation timing** — Different hash algorithms take different times; timing variations may reveal which algorithm is used.

**Testing approach:**
1. Send multiple requests with controlled variations in the MAC/signature value.
2. Measure response times with sub-millisecond precision (use Burp Intruder's response time column or custom scripts).
3. Statistical analysis of timing data across hundreds of requests can reveal timing leaks.

```python
# Basic timing comparison test
import requests
import time
import statistics

def measure_response_time(url, data, iterations=50):
    times = []
    for _ in range(iterations):
        start = time.perf_counter()
        requests.post(url, data=data)
        elapsed = time.perf_counter() - start
        times.append(elapsed)
    return statistics.mean(times), statistics.stdev(times)

# Compare timing for correct vs incorrect first byte of HMAC
correct_prefix = measure_response_time(url, {"mac": "aa" + "00" * 31})
wrong_prefix = measure_response_time(url, {"mac": "bb" + "00" * 31})
print(f"Correct prefix: {correct_prefix[0]:.6f}s +/- {correct_prefix[1]:.6f}")
print(f"Wrong prefix: {wrong_prefix[0]:.6f}s +/- {wrong_prefix[1]:.6f}")
```

## Detection & Mitigation Awareness

Testing for weak cryptography is largely passive and difficult to detect. The tester is analyzing data already returned by the application. Padding oracle attacks generate more traffic (up to 256 requests per byte) but individual requests appear normal.

**Indicators that might alert defenders:**
- High volume of requests with systematically modified encrypted parameters (padding oracle).
- Repeated requests with slight variations in cookie values.
- Requests triggering unusual error rates (500 errors from invalid decryption).
- Systematic byte-walking patterns in parameter values (characteristic of padding oracle tools).

**Report recommendations:**
- Replace MD5/SHA-1 password hashing with Argon2id or bcrypt.
- Use AES-GCM or ChaCha20-Poly1305 (authenticated encryption) instead of AES-CBC.
- Generate IVs using CSPRNG; never reuse them.
- Store keys in secrets management systems (HashiCorp Vault, AWS KMS, Azure Key Vault).
- Use established cryptographic libraries; never implement custom crypto.
- Ensure error messages for decryption failures are identical regardless of failure type.
- Use constant-time comparison functions for all MAC and signature verification.
- Implement encrypt-then-MAC to prevent padding oracle attacks at the protocol level.
- Audit dependencies for known cryptographic vulnerabilities (e.g., CVE databases for OpenSSL, Bouncy Castle).

## Cross-References

- [Token Predictability](token-predictability.md) — Randomness analysis for session tokens
- [Key Management](key-management.md) — Secure key storage and rotation

## References

- OWASP WSTG: Testing for Weak Cryptography (WSTG-CRYP-03)
- OWASP Password Storage Cheat Sheet
- NIST SP 800-131A Rev 2: Transitioning the Use of Cryptographic Algorithms
- Vaudenay, S. (2002): Security Flaws Induced by CBC Padding
- PadBuster: https://github.com/AonCyberLabs/PadBuster
- CWE-327: Use of a Broken or Risky Cryptographic Algorithm
