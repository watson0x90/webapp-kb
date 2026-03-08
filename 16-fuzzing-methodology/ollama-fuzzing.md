# Local LLM-Augmented Fuzzing with Ollama

> **OWASP Mapping:** N/A — AI-Augmented Methodology
> **OWASP Top 10:** N/A
> **CWE:** N/A
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Traditional web application fuzzing relies on static wordlists and pattern-based mutations. While effective for known vulnerability classes, these approaches struggle with context-aware payload generation and intelligent response interpretation. Local large language models (LLMs) running through Ollama bridge this gap by providing on-demand, context-aware intelligence directly on the tester's machine.

**Why local LLMs over cloud APIs for fuzzing:**

| Factor | Local (Ollama) | Cloud API (OpenAI/Anthropic) |
|--------|---------------|------------------------------|
| Privacy | Data never leaves your network | Request data sent to third party |
| Speed | No network latency (~10-50 tok/s CPU, ~100-200 GPU) | Network round-trip (~100+ tok/s) |
| Cost | Free after download | $0.01-0.10+ per analysis call |
| Offline | Works without internet | Requires connectivity |
| Rate Limits | None | Throttled under heavy use |
| Data Sensitivity | Safe for client engagements | Risk of leaking client data |

During penetration testing engagements, you frequently handle sensitive client data — URLs, parameters, session tokens, and application logic. Sending this data to external APIs violates most engagement rules of engagement (ROE). Local LLMs eliminate this concern entirely.

---

## Technical Deep-Dive

### Installing Ollama

```bash
# Linux (recommended for pentest VMs)
curl -fsSL https://ollama.com/install.sh | sh
ollama serve &

# macOS
brew install ollama

# Windows — use native installer from https://ollama.com/download or install inside WSL2
```

### Pulling Models for Fuzzing

```bash
ollama pull llama3.1:8b    # Primary recommendation
ollama pull mistral:7b     # Strong reasoning, faster
ollama pull phi3:mini       # Fastest, smallest footprint
ollama pull qwen2:7b       # Strong at code/technical analysis
ollama pull codellama:7b   # Code-focused analysis
ollama list                # Verify downloaded models
```

### Model Selection Guide

| Model | Size | RAM Required | Best For | Inference Speed |
|-------|------|-------------|----------|-----------------|
| **Llama 3.1 8B** | 4.7 GB | ~8 GB | Overall payload generation, contextual reasoning | Medium |
| **Mistral 7B** | 4.1 GB | ~8 GB | Response analysis, classification, structured output | Medium-Fast |
| **Phi-3 Mini 3.8B** | 2.3 GB | ~4 GB | High-volume response classification | Fast |
| **Qwen2 7B** | 4.4 GB | ~8 GB | Code analysis, error message parsing | Medium |
| **CodeLlama 7B** | 3.8 GB | ~6 GB | Source code leak analysis, serialized data | Medium |

**Hardware guidance:**

- **Minimum viable:** 16 GB RAM, any modern CPU — runs 8B models at ~10 tokens/sec
- **Recommended:** 16 GB RAM + NVIDIA GPU (6 GB+ VRAM) — runs 8B models at ~100 tokens/sec
- **GPU acceleration:** Ollama auto-detects CUDA (NVIDIA), ROCm (AMD), and Metal (Apple Silicon)

### Ollama API Usage

**CLI — quick interactive use:**

```bash
# One-shot generation (non-interactive)
ollama run llama3.1:8b "Generate 10 SQL injection payloads for a MySQL login form that bypass common WAF rules"

# Pipe output directly to a wordlist file
ollama run llama3.1:8b "Generate 50 XSS payloads that avoid using script tags. One per line, no explanations." > xss_payloads.txt
```

**REST API — for scripting and automation:**

```bash
curl -s http://localhost:11434/api/generate -d '{
  "model": "llama3.1:8b",
  "prompt": "Generate XSS payloads for an HTML attribute context where < and > are filtered",
  "stream": false,
  "options": { "temperature": 0.7, "num_predict": 2048 }
}' | jq -r '.response'
```

**Python (ollama library):**

```python
import ollama

response = ollama.chat(model='llama3.1:8b', messages=[
    {'role': 'system', 'content': 'You are a web security expert. Output only payloads, one per line.'},
    {'role': 'user', 'content': 'Generate 20 SQL injection payloads for MySQL with WAF bypass.'}
])
print(response['message']['content'])
```

### Prompt Engineering for Payload Generation

Effective prompt engineering is critical. Vague prompts produce generic payloads; specific, structured prompts generate targeted, context-aware attack strings.

**SQL Injection:**

```
You are a web security expert specializing in SQL injection. Generate 20 SQL injection
payloads for a {MySQL|MSSQL|PostgreSQL} application. The application filters
{single quotes|UNION keyword|spaces}. Focus on bypass techniques including encoding,
case manipulation, and alternative syntax. Output one payload per line, no explanation.
```

**XSS:**

```
Generate 20 XSS payloads for {HTML attribute|JavaScript string|URL parameter} context.
The WAF blocks {script tags|onerror|alert|javascript: scheme}. Use alternative event
handlers, encoding tricks, and lesser-known vectors. One payload per line.
```

**WAF bypass refinement:**

```
This payload was blocked by a WAF: {BLOCKED_PAYLOAD}
The WAF returned 403 with body: "Request blocked by security module"
Generate 15 alternatives using different syntax, encoding, or techniques. Consider:
double encoding, Unicode normalization, HTTP parameter pollution, case variations.
```

**SSTI probes:**

```
Generate template injection test strings for {Jinja2|Twig|Freemarker|Velocity}.
Include both detection probes (mathematical expressions) and exploitation payloads
(command execution). One per line, no explanations.
```

### Prompt Engineering for Response Analysis

**Single response classification:**

```
Classify this HTTP response as: NORMAL, ERROR, BLOCKED_BY_WAF, INTERESTING_BEHAVIOR,
or VULNERABILITY. Classification on first line, one-sentence explanation on second.

Status: {STATUS_CODE} | Size: {SIZE} bytes
Body (first 500 chars): {BODY}
```

**Batch pattern analysis:**

```
I have 500 HTTP responses from fuzzing a login endpoint. Unique patterns:
1. 200, 4521 bytes, "Invalid credentials" (450 responses)
2. 200, 4523 bytes, "Invalid credentials" (30 responses -- note size difference)
3. 500, 12044 bytes, contains "SQLException" (3 responses)
4. 200, 8891 bytes, "Welcome admin" (2 responses)
Which patterns suggest vulnerabilities? Rank by severity.
```

**Error message extraction:**

```
Extract sensitive information from this error message. Categorize each finding as:
technology version, file path, database detail, internal IP, username, or config detail.
{ERROR_MESSAGE}
```

### Building a Fuzzing Loop with Ollama

The most powerful application is the iterative fuzzing loop:

1. **Seed** — Describe the target context, request initial payload set
2. **Execute** — Send payloads via ffuf or curl, collect responses as JSON
3. **Analyze** — Feed response summaries back to Ollama for classification
4. **Refine** — Ollama generates targeted follow-up payloads based on patterns
5. **Repeat** — Continue until diminishing returns (typically 3-5 iterations)

### Ollama Payload Generator Script

```python
#!/usr/bin/env python3
"""ollama_payload_generator.py - Generate and refine fuzzing payloads using Ollama."""

import argparse, json, sys
import ollama, requests

def generate_payloads(model, context, count, temperature=0.7):
    prompt = f"""You are a web application security expert. Generate exactly {count}
unique fuzzing payloads for this context: {context}
Rules: One payload per line. No explanations, numbering, or markdown.
Include encoding variations and bypass techniques."""
    response = ollama.generate(model=model, prompt=prompt,
                                options={'temperature': temperature, 'num_predict': 4096})
    return [l.strip() for l in response['response'].strip().split('\n') if l.strip()]

def send_payloads(target_url, payloads, method='GET', param='FUZZ'):
    results = []
    for i, payload in enumerate(payloads):
        try:
            if method.upper() == 'GET':
                resp = requests.get(target_url.replace('FUZZ', payload), timeout=10, allow_redirects=False)
            else:
                resp = requests.post(target_url, data={param: payload}, timeout=10, allow_redirects=False)
            results.append({'payload': payload, 'status': resp.status_code,
                           'size': len(resp.content), 'time_ms': resp.elapsed.total_seconds() * 1000,
                           'body_preview': resp.text[:200]})
        except requests.RequestException as e:
            results.append({'payload': payload, 'error': str(e)})
        if (i + 1) % 25 == 0:
            print(f"[*] Sent {i+1}/{len(payloads)} payloads", file=sys.stderr)
    return results

def analyze_results(model, results, context):
    summary = [f"Payload: {r['payload'][:80]} | Status: {r['status']} | Size: {r['size']}"
               for r in results if 'error' not in r]
    prompt = f"""Analyze these fuzzing results for context: {context}
{chr(10).join(summary[:50])}
Identify anomalous responses, then output 20 new refined payloads after NEW_PAYLOADS:"""
    return ollama.generate(model=model, prompt=prompt, options={'num_predict': 4096})['response']

def main():
    parser = argparse.ArgumentParser(description='AI-augmented payload generation')
    parser.add_argument('--model', default='llama3.1:8b')
    parser.add_argument('--context', required=True, help='Target context description')
    parser.add_argument('--count', type=int, default=50)
    parser.add_argument('--target', help='Target URL with FUZZ marker (optional)')
    parser.add_argument('--iterations', type=int, default=3)
    parser.add_argument('--output', default='payloads.txt')
    args = parser.parse_args()

    all_payloads = []
    for iteration in range(args.iterations):
        print(f"\n[+] Iteration {iteration+1}/{args.iterations}", file=sys.stderr)
        if iteration == 0:
            payloads = generate_payloads(args.model, args.context, args.count)
        else:
            analysis = analyze_results(args.model, results, args.context)
            if 'NEW_PAYLOADS:' in analysis:
                payloads = [l.strip() for l in analysis.split('NEW_PAYLOADS:')[1].strip().split('\n') if l.strip()]
            else:
                print("[!] No new payloads from analysis, stopping", file=sys.stderr)
                break
        all_payloads.extend(payloads)
        print(f"[+] Generated {len(payloads)} payloads (total: {len(all_payloads)})", file=sys.stderr)
        if args.target:
            results = send_payloads(args.target, payloads)
        else:
            break

    unique_payloads = list(dict.fromkeys(all_payloads))
    with open(args.output, 'w') as f:
        f.write('\n'.join(unique_payloads))
    print(f"\n[+] Wrote {len(unique_payloads)} unique payloads to {args.output}", file=sys.stderr)

if __name__ == '__main__':
    main()
```

**Usage:**

```bash
# Generate payloads only (no target)
python3 ollama_payload_generator.py --context "MySQL login form, single quotes filtered" --count 100

# Generate and test with iterative refinement
python3 ollama_payload_generator.py --context "search parameter, PostgreSQL backend" \
  --target "https://target.com/search?q=FUZZ" --iterations 3 --output sqli_payloads.txt
```

### Ollama Response Classifier Script

```python
#!/usr/bin/env python3
"""ollama_response_classifier.py - Classify fuzzing responses using Ollama."""

import argparse, json, sys
import ollama

CATEGORIES = ['NORMAL', 'ERROR', 'BLOCKED_BY_WAF', 'INTERESTING', 'VULNERABILITY']

def classify_response(model, resp_data):
    prompt = f"""Classify this HTTP response into exactly one category: {', '.join(CATEGORIES)}
Payload: {resp_data.get('payload','N/A')[:100]}
Status: {resp_data.get('status','N/A')} | Size: {resp_data.get('size','N/A')} bytes
Body preview: {resp_data.get('body_preview','N/A')[:300]}
ONLY the category on line 1, one-sentence explanation on line 2."""
    result = ollama.generate(model=model, prompt=prompt, options={'temperature': 0, 'num_predict': 100})
    lines = result['response'].strip().split('\n')
    category = lines[0].strip().upper().replace(' ', '_')
    explanation = lines[1].strip() if len(lines) > 1 else ''
    if category not in CATEGORIES:
        category = next((c for c in CATEGORIES if c in category), 'NORMAL')
    return category, explanation

def main():
    parser = argparse.ArgumentParser(description='Classify fuzzing responses with Ollama')
    parser.add_argument('--input', required=True, help='JSON file with fuzzing results')
    parser.add_argument('--model', default='mistral:7b')
    parser.add_argument('--output', default='classified.json')
    parser.add_argument('--interesting-only', action='store_true')
    args = parser.parse_args()

    with open(args.input) as f:
        responses = json.load(f)
    print(f"[+] Classifying {len(responses)} responses with {args.model}", file=sys.stderr)

    classified = []
    for i, resp in enumerate(responses):
        cat, expl = classify_response(args.model, resp)
        classified.append({**resp, 'classification': cat, 'explanation': expl})
        if (i+1) % 10 == 0:
            print(f"[*] Classified {i+1}/{len(responses)}", file=sys.stderr)

    if args.interesting_only:
        classified = [c for c in classified if c['classification'] != 'NORMAL']
    with open(args.output, 'w') as f:
        json.dump(classified, f, indent=2)
    for cat in CATEGORIES:
        count = sum(1 for c in classified if c['classification'] == cat)
        if count: print(f"  {cat}: {count}", file=sys.stderr)
    print(f"[+] Results written to {args.output}", file=sys.stderr)

if __name__ == '__main__':
    main()
```

### Performance Optimization

**Keep models loaded in memory:**

```bash
curl http://localhost:11434/api/generate -d '{"model":"llama3.1:8b","prompt":"","keep_alive":"30m"}'
```

**Batching strategies:** Group multiple response classifications into a single prompt (5-10 at a time). Pre-generate large payload sets before the fuzzing run starts. Use streaming for real-time analysis during active fuzzing. Set `num_predict` to limit response length (100 tokens for classification tasks).

### Limitations and Practical Considerations

**LLM hallucination in payloads:** Approximately 10-20% of generated payloads may be syntactically invalid. Always test against a controlled environment first. Use LLM payloads as supplementary to established wordlists.

**Inconsistent output formatting:** Post-process output to strip unwanted formatting:

```bash
ollama run llama3.1:8b "..." | sed 's/^[0-9]*[\.\)]\s*//' | grep -v '^$' | grep -v '^#' > clean_payloads.txt
```

**Speed tradeoff:** Use LLMs for targeted generation (dozens to hundreds of payloads), not brute-force volume (millions). Combine with traditional wordlists for comprehensive coverage.

**Temperature control:** Set `temperature: 0` for reproducible output or `temperature: 0.7-1.0` for creative variation.

---

## Detection & Mitigation Awareness

From the defender's perspective, AI-generated payloads present challenges:

- LLM-generated payloads exhibit more natural variation than pattern-based mutation, making signature-based WAF rules less effective
- The iterative refinement loop specifically targets and adapts to observed defenses
- Defenders should focus on behavioral analysis (anomalous request patterns, unusual parameter entropy) rather than signature matching alone
- Rate limiting and CAPTCHA remain effective regardless of payload sophistication
- Response normalization (consistent error pages, generic messages) reduces information available for LLM analysis

---

## Cross-References

- [ML Anomaly Detection for Fuzzing](ml-anomaly-detection.md) — Complement LLM analysis with statistical anomaly detection
- [AI Fuzzing Tools and Pipelines](ai-fuzzing-tools-and-pipelines.md) — Integrate Ollama into complete automated pipelines
- [Response Analysis and Triage](response-analysis-and-triage.md) — Manual and automated response analysis techniques

---

## References

- Ollama official documentation: https://ollama.com
- Ollama GitHub repository: https://github.com/ollama/ollama
- Ollama Python library: https://github.com/ollama/ollama-python
- Llama 3.1 model card: https://ai.meta.com/blog/meta-llama-3-1/
- Mistral 7B: https://mistral.ai/news/announcing-mistral-7b/
- Phi-3 technical report: https://arxiv.org/abs/2404.14219
