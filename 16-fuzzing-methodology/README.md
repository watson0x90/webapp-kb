← [Section 15 — Code Examples](../15-code-examples/README.md) | Section 16 — Fuzzing Methodology | None →

---

# Section 16 — Fuzzing Methodology

> **OWASP Testing Guide Reference:** WSTG-INPV (Input Validation) — Cross-cutting methodology

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| Fuzzing Fundamentals | [fuzzing-fundamentals.md](./fuzzing-fundamentals.md) | N/A | N/A | N/A | Theory, fuzzing types (mutation/generation/smart), methodology lifecycle, success metrics |
| Parameter & Input Fuzzing | [parameter-and-input-fuzzing.md](./parameter-and-input-fuzzing.md) | WSTG-INPV-17 | Medium | Low | Hidden parameter discovery, input vectors, type confusion, boundary testing |
| API Fuzzing | [api-fuzzing.md](./api-fuzzing.md) | WSTG-INPV-01 | Medium | Medium | REST/GraphQL/gRPC endpoint and parameter fuzzing, schema-based testing |
| Header & Cache Fuzzing | [header-and-cache-fuzzing.md](./header-and-cache-fuzzing.md) | WSTG-INPV-15 | Medium | Medium | Unkeyed header discovery, cache poisoning, host header variations |
| Turbo Intruder & High-Speed Fuzzing | [turbo-intruder-and-high-speed.md](./turbo-intruder-and-high-speed.md) | N/A | High | Medium | Python-scripted attacks, single-packet technique, race condition fuzzing |
| Mutation & Generation Fuzzing | [mutation-and-generation-fuzzing.md](./mutation-and-generation-fuzzing.md) | N/A | Medium | Low | Smart mutation strategies, protocol-aware fuzzing, Radamsa, custom mutators |
| Wordlist Curation | [wordlist-curation.md](./wordlist-curation.md) | N/A | N/A | N/A | Building custom wordlists, SecLists guide, CeWL, context-specific lists |
| VHost & Subdomain Fuzzing | [vhost-and-subdomain-fuzzing.md](./vhost-and-subdomain-fuzzing.md) | WSTG-INFO-04 | Medium | Low | Virtual host discovery, SNI-based fuzzing, cloud-specific patterns |
| Business Logic Fuzzing | [business-logic-fuzzing.md](./business-logic-fuzzing.md) | WSTG-BUSL-01 | Low | Medium | Boundary values, type confusion, integer overflow, state fuzzing |
| WebSocket Fuzzing | [websocket-fuzzing.md](./websocket-fuzzing.md) | WSTG-CLNT-10 | Low | Medium | Message format mutation, opcode fuzzing, injection through WebSocket |
| Response Analysis & Triage | [response-analysis-and-triage.md](./response-analysis-and-triage.md) | N/A | N/A | N/A | Status codes, size differentials, timing analysis, false positive elimination |
| Ollama-Powered Fuzzing | [ollama-fuzzing.md](./ollama-fuzzing.md) | N/A | Low | Low | Local LLM payload generation, response classification, prompt engineering |
| ML Anomaly Detection | [ml-anomaly-detection.md](./ml-anomaly-detection.md) | N/A | Low | Low | Response clustering, classifiers, feature extraction, real-time scoring |
| AI Fuzzing Tools & Pipelines | [ai-fuzzing-tools-and-pipelines.md](./ai-fuzzing-tools-and-pipelines.md) | N/A | Low | Low | End-to-end AI pipelines, Ollama + ML + Burp integration, automation |

## Section Overview

Comprehensive fuzzing methodology for web application penetration testing, covering traditional techniques (parameter, API, header, WebSocket fuzzing), advanced tooling (Turbo Intruder, Radamsa), wordlist management, and cutting-edge AI/ML-augmented approaches using Ollama and lightweight machine learning models for intelligent payload generation and response analysis.
