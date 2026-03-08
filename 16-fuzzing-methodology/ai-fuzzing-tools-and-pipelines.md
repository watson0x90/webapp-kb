# AI Fuzzing Tools and Pipelines

> **OWASP Mapping:** N/A — AI-Augmented Methodology
> **OWASP Top 10:** N/A
> **CWE:** N/A
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Individual AI components — LLM payload generation, ML anomaly detection, automated response classification — become significantly more powerful when orchestrated into a coherent pipeline. This file covers existing AI-powered fuzzing tools, integration patterns with Burp Suite, and the construction of end-to-end automated pipelines combining local LLMs, machine learning, and traditional fuzzing infrastructure.

The goal is not to replace manual testing but to amplify it. A well-constructed AI pipeline reduces time spent on repetitive tasks (payload generation, response review) and surfaces high-value findings faster, allowing the tester to focus on exploitation and creative attack paths.

---

## Technical Deep-Dive

### Existing AI Fuzzing Tools and Frameworks

#### BurpGPT

Commercial Burp Suite extension integrating LLMs into the scanning workflow. Intercepts Burp traffic and feeds requests/responses to an LLM for analysis.

- Supports OpenAI API, Azure OpenAI, and local Ollama endpoints
- Generates natural-language vulnerability descriptions
- **Setup with Ollama:** Configure endpoint to `http://localhost:11434/v1/chat/completions`, set model to `llama3.1:8b`
- **Limitations:** Commercial licensing, slow with large traffic volumes, quality depends on prompt configuration

#### AI-Powered Nuclei

Nuclei templates can be AI-generated for custom detection patterns:

```bash
nuclei -u https://target.com -o results.json -jsonl

# Generate custom templates with Ollama
ollama run llama3.1:8b "Write a Nuclei YAML template that detects open redirect by testing parameters (url, redirect, next) with an external domain. Include matchers for 302 and Location header."
```

#### Burp Montoya API with Ollama

Custom Burp extensions calling Ollama enable deep LLM integration into manual testing workflows. The extension registers an HTTP handler that intercepts responses, sends interesting ones (errors, large bodies) to Ollama for analysis via the REST API at `localhost:11434/api/generate`, and logs findings to the Burp output panel.

#### Caido with AI Integration

Caido supports plugin development with workflow automation that can invoke local LLM APIs for response analysis, though the ecosystem is less mature than Burp's.

#### Interactive LLM Payload Brainstorming

For complex injection points, conversational AI remains valuable through iterative refinement: describe target context, request payloads, report which were blocked, request refined alternatives based on feedback.

### End-to-End AI Fuzzing Pipeline

```
┌─────────────┐    ┌──────────────┐    ┌─────────────┐
│ Stage 1:     │    │ Stage 2:      │    │ Stage 3:     │
│ Target       │───>│ Payload       │───>│ Fuzzing      │
│ Analysis     │    │ Generation    │    │ Execution    │
│ (Ollama)     │    │ (Ollama)      │    │ (ffuf/curl)  │
└─────────────┘    └──────────────┘    └─────────────┘
                                              │
┌─────────────┐    ┌──────────────┐    ┌──────┴──────┐
│ Stage 7:     │    │ Stage 6:      │    │ Stage 4:     │
│ Human        │<───│ LLM Triage    │<───│ Response     │
│ Review       │    │ (Ollama)      │    │ Collection   │
└─────────────┘    └──────────────┘    └─────────────┘
                          ^                   │
                   ┌──────┴──────┐            │
                   │ Stage 5:     │<───────────┘
                   │ ML Analysis  │
                   │ (sklearn)    │
                   └─────────────┘
```

- **Stage 1: Target Analysis** — Feed application structure/responses to Ollama to identify high-value fuzzing targets and suggest strategies
- **Stage 2: Payload Generation** — Ollama generates context-aware payloads for each identified target
- **Stage 3: Fuzzing Execution** — ffuf/Turbo Intruder sends payloads, collects structured JSON output
- **Stage 4: Response Collection** — Parse and store responses with metadata (status, size, time, headers)
- **Stage 5: ML Analysis** — Isolation Forest + DBSCAN flag anomalies and cluster similar responses
- **Stage 6: LLM Triage** — Feed anomalies to Ollama for natural-language classification and explanation
- **Stage 7: Human Review** — Analyst reviews AI-prioritized, AI-explained findings (10x faster)

### Integrating with Burp Suite

**Exporting Burp results for ML analysis:**

```bash
# In Burp: Target > Site map > Right-click > Save selected items (XML)
python3 -c "
from ml_anomaly_detection import load_burp_xml, detect_anomalies
df = load_burp_xml('burp_export.xml')
anomalies = detect_anomalies(df)
print(anomalies.head(20))
"
```

**Feeding ML results back into Burp:** Extract payloads from ML anomalies into a wordlist for Burp Intruder retesting:

```python
def create_burp_intruder_wordlist(anomalies, output='ml_flagged_payloads.txt'):
    with open(output, 'w') as f:
        for anomaly in anomalies:
            f.write(anomaly['payload'] + '\n')
```

**BCheck custom scans:** Use Ollama to generate BCheck definitions for specific vulnerability patterns:

```bash
ollama run llama3.1:8b "Write a Burp BCheck definition that tests for SSRF by replacing URL parameter values with http://169.254.169.254/latest/meta-data/ and checking for AWS metadata in the response."
```

This approach lets you rapidly prototype detection logic for novel or application-specific vulnerability patterns without manually writing BCheck YAML from scratch.

### CLI Pipeline Orchestration

```bash
#!/bin/bash
# ai_fuzz.sh - End-to-end AI fuzzing pipeline
TARGET="$1"; CONTEXT="$2"; MODEL="${3:-llama3.1:8b}"; COUNT="${4:-200}"

echo "[+] Stage 1-2: Generating $COUNT payloads..."
python3 ollama_payload_generator.py --model "$MODEL" --context "$CONTEXT" --count "$COUNT" --output payloads.txt

echo "[+] Stage 3: Fuzzing with ffuf..."
ffuf -u "$TARGET" -w payloads.txt -o results.json -of json -rate 50 -mc all -ac -s

echo "[+] Stage 4-5: ML analysis..."
python3 fuzzing_anomaly_detector.py --input results.json --baseline-count 30 --output anomalies.json

echo "[+] Stage 6: LLM triage..."
python3 ollama_triage.py --input anomalies.json --model "$MODEL" --output report.md

echo "[+] Pipeline complete. Review: report.md"
```

**Usage:**

```bash
./ai_fuzz.sh "https://target.com/search?q=FUZZ" "search parameter, PHP backend, reflected input"
./ai_fuzz.sh "https://target.com/login" "POST login form, MySQL backend" mistral:7b 500
```

### Complete Pipeline Orchestration Script

```python
#!/usr/bin/env python3
"""ai_fuzzing_pipeline.py - End-to-end AI-augmented fuzzing pipeline."""

import argparse, json, os, subprocess, sys, tempfile
import numpy as np, pandas as pd
import ollama
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

def stage_1_analyze(model, url, context):
    print("[+] Stage 1: Target analysis", file=sys.stderr)
    resp = ollama.generate(model=model, prompt=f"Analyze this web target for fuzzing:\nURL: {url}\nContext: {context}\nSuggest top 3 vulnerability types to test.", options={'temperature': 0.3})
    return resp['response']

def stage_2_generate(model, context, count):
    print(f"[+] Stage 2: Generating {count} payloads", file=sys.stderr)
    resp = ollama.generate(model=model, prompt=f"Generate {count} unique fuzzing payloads for: {context}\nInclude SQLi, XSS, SSTI, path traversal, command injection. One per line, no explanations.", options={'temperature': 0.8, 'num_predict': 8192})
    payloads = [l.strip() for l in resp['response'].split('\n') if l.strip()]
    print(f"    Generated {len(payloads)} payloads", file=sys.stderr)
    return payloads

def stage_3_fuzz(url, payloads, rate=50):
    print(f"[+] Stage 3: Fuzzing {url}", file=sys.stderr)
    pf = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
    pf.write('\n'.join(payloads)); pf.close()
    of = tempfile.NamedTemporaryFile(suffix='.json', delete=False); of.close()
    try:
        subprocess.run(['ffuf', '-u', url, '-w', pf.name, '-o', of.name, '-of', 'json',
                        '-rate', str(rate), '-timeout', '10', '-mc', 'all', '-ac', '-s'],
                       capture_output=True, timeout=300)
        with open(of.name) as f:
            return json.load(f)
    finally:
        os.unlink(pf.name); os.unlink(of.name)

def stage_4_collect(ffuf_results):
    records = [{'payload': r.get('input',{}).get('FUZZ',''), 'status_code': r.get('status',0),
                'size': r.get('length',0), 'time_ms': r.get('duration',0)/1e6,
                'word_count': r.get('words',0), 'line_count': r.get('lines',0)}
               for r in ffuf_results.get('results', [])]
    return pd.DataFrame(records)

def stage_5_ml(df, baseline_count=30):
    print("[+] Stage 5: ML anomaly detection", file=sys.stderr)
    features = ['status_code', 'size', 'time_ms', 'word_count', 'line_count']
    X = df[features].fillna(0).values
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    baseline = min(baseline_count, len(X) // 3)
    iso = IsolationForest(contamination=0.05, n_estimators=200, random_state=42)
    iso.fit(X_scaled[:baseline])
    df['anomaly_score'] = iso.decision_function(X_scaled)
    df['is_anomaly'] = iso.predict(X_scaled) == -1
    print(f"    Found {df['is_anomaly'].sum()} anomalies", file=sys.stderr)
    return df[df['is_anomaly']].sort_values('anomaly_score')

def stage_6_triage(model, anomalies_df):
    print(f"[+] Stage 6: LLM triage of {len(anomalies_df)} anomalies", file=sys.stderr)
    triaged = []
    for _, row in anomalies_df.iterrows():
        resp = ollama.generate(model=model, prompt=f"Classify as FALSE_POSITIVE/LOW/MEDIUM/HIGH/CRITICAL:\nPayload: {row['payload'][:80]}\nStatus: {int(row['status_code'])} | Size: {int(row['size'])} | Score: {row['anomaly_score']:.4f}\nOne word, then one sentence.", options={'temperature': 0, 'num_predict': 80})
        entry = row.to_dict()
        entry['triage'] = resp['response'].strip()
        triaged.append(entry)
    return triaged

def stage_7_report(triaged, output_file):
    with open(output_file, 'w') as f:
        f.write(f"# AI Fuzzing Pipeline Report\n\nAnomalies: {len(triaged)}\n\n")
        for i, finding in enumerate(triaged, 1):
            f.write(f"### Finding {i}\n- Payload: `{finding['payload'][:80]}`\n")
            f.write(f"- Status: {int(finding['status_code'])} | Size: {int(finding['size'])} | Score: {finding['anomaly_score']:.4f}\n")
            f.write(f"- Triage: {finding['triage']}\n\n")

def main():
    parser = argparse.ArgumentParser(description='End-to-end AI fuzzing pipeline')
    parser.add_argument('--url', required=True, help='Target URL with FUZZ marker')
    parser.add_argument('--context', required=True, help='Target context description')
    parser.add_argument('--model', default='llama3.1:8b')
    parser.add_argument('--count', type=int, default=200)
    parser.add_argument('--rate', type=int, default=50)
    parser.add_argument('--output', default='pipeline_report.md')
    args = parser.parse_args()

    stage_1_analyze(args.model, args.url, args.context)
    payloads = stage_2_generate(args.model, args.context, args.count)
    ffuf_results = stage_3_fuzz(args.url, payloads, args.rate)
    df = stage_4_collect(ffuf_results)
    if len(df) == 0:
        print("[!] No responses collected.", file=sys.stderr); sys.exit(1)
    anomalies = stage_5_ml(df)
    if len(anomalies) == 0:
        print("[+] No anomalies detected.", file=sys.stderr)
        stage_7_report([], args.output)
    else:
        stage_7_report(stage_6_triage(args.model, anomalies), args.output)
    print(f"\n[+] Pipeline complete. Review: {args.output}", file=sys.stderr)

if __name__ == '__main__':
    main()
```

**Usage:**

```bash
python3 ai_fuzzing_pipeline.py \
  --url "https://target.com/search?q=FUZZ" \
  --context "search endpoint, PHP backend, reflected input" \
  --count 300 --rate 30 --output findings.md
```

### Feedback Loops and Continuous Improvement

**Payload refinement:** After each run, extract successful payloads and feed them back to Ollama: "These payloads were successful against [technology]. Generate 50 variations." Build engagement-specific wordlists that accumulate effective payloads.

**ML model improvement:** Label anomalies as true/false positives after human review. Accumulate labeled data across engagements. Retrain with supervised methods (Random Forest) once you have 200+ examples. Save models per application stack (PHP, Java, .NET) for reuse.

**Prompt refinement:** Track which prompt templates produce the highest-quality payloads. Version control prompt templates alongside tooling.

```python
import json

def save_labeled_result(finding, is_true_positive, labels_file='labeled_data.jsonl'):
    finding['is_true_positive'] = is_true_positive
    with open(labels_file, 'a') as f:
        f.write(json.dumps(finding, default=str) + '\n')
```

### Cost and Performance Analysis

| Approach | Cost | Speed | Quality | Privacy | Best For |
|----------|------|-------|---------|---------|----------|
| Local Ollama (CPU) | Free | ~10-50 tok/s | Good (8B) | Full | Pentest engagements |
| Local Ollama (GPU) | Free | ~100-200 tok/s | Good (8B) | Full | Heavy automation |
| OpenAI/Anthropic API | ~$0.01-0.05/call | ~100+ tok/s | Excellent | Limited | Non-sensitive research |
| Hybrid | Low | Variable | High | Partial | Best of both worlds |

**Hybrid strategy:** Use local Ollama for payload generation (contains sensitive context) and initial classification. Use cloud APIs only for anonymized, high-complexity analysis where model quality significantly impacts results.

### Practical Deployment

**Laptop setup (16GB RAM minimum):**

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.1:8b
pip install ollama scikit-learn pandas numpy requests matplotlib
```

**Engagement workflow:**

1. Pre-engagement: pull models, verify scripts, test Ollama
2. Recon: Stage 1 analysis of discovered endpoints
3. Testing: full pipeline against each target parameter
4. Reporting: LLM drafts finding descriptions from triaged results
5. Post-engagement: label true/false positives, update training data

**Pre-built Docker container:**

```dockerfile
FROM python:3.11-slim
RUN pip install ollama scikit-learn pandas numpy requests matplotlib
RUN apt-get update && apt-get install -y curl && \
    curl -fsSL https://ollama.com/install.sh | sh
RUN curl -L https://github.com/ffuf/ffuf/releases/latest/download/ffuf_linux_amd64.tar.gz | \
    tar xz -C /usr/local/bin/
COPY scripts/ /opt/ai-fuzzing/
WORKDIR /opt/ai-fuzzing
RUN ollama serve & sleep 5 && ollama pull llama3.1:8b
ENTRYPOINT ["python3", "ai_fuzzing_pipeline.py"]
```

**Offline capability:** Once models are downloaded, the entire pipeline works without internet — critical for air-gapped environments and restricted client networks.

### Limitations and Caveats

**LLM hallucination:** 10-20% of generated payloads may contain syntax errors. Always validate manually. Combine with established wordlists (SecLists, PayloadsAllTheThings) for critical testing.

**False confidence:** AI classification is probabilistic. Never report findings based solely on AI classification — verify every finding manually.

**Model quality tradeoff:** 7-8B models miss nuances that larger models catch. Consider a second pass with cloud APIs for the most anomalous responses on complex targets.

**Not a replacement for manual testing:** AI handles volume; human expertise handles creativity and contextual understanding.

**Reproducibility:** Set `temperature=0` when consistency matters. Accept variation (`temperature=0.7-1.0`) when generating diverse payload sets.

---

## Detection & Mitigation Awareness

AI-augmented fuzzing is invisible to the target application from the server's perspective. However, defenders may notice:

- **Unusual payload diversity:** AI payloads exhibit more variation than pattern-based mutation, potentially triggering WAF anomaly detection based on request entropy
- **Adaptive behavior:** The feedback loop means payloads evolve in response to defenses, characteristic of manual testing but unusual for automated tools
- **Targeted payloads:** Context-aware payloads may bypass signature-based WAF rules more effectively

Defenders should focus on behavioral detection (request rate, session patterns, parameter entropy) rather than signature matching.

---

## Cross-References

- [Local LLM-Augmented Fuzzing with Ollama](ollama-fuzzing.md) — Detailed Ollama setup, prompt engineering, and standalone scripts
- [ML Anomaly Detection for Fuzzing](ml-anomaly-detection.md) — In-depth ML algorithms, feature engineering, and model tuning
- [Response Analysis and Triage](response-analysis-and-triage.md) — Manual response analysis to complement AI-driven approaches
- [Burp Suite Extensions Ecosystem](../01-burp-suite-fundamentals/extensions-ecosystem.md) — Building custom Burp extensions

---

## References

- Ollama documentation: https://ollama.com
- scikit-learn user guide: https://scikit-learn.org/stable/user_guide.html
- ffuf documentation: https://github.com/ffuf/ffuf
- BurpGPT: https://github.com/aress31/burpgpt
- Nuclei: https://github.com/projectdiscovery/nuclei
- SecLists: https://github.com/danielmiessler/SecLists
- Burp Montoya API: https://portswigger.net/burp/documentation/desktop/extensions/creating
