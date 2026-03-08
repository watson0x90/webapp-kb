# Machine Learning Anomaly Detection for Fuzzing

> **OWASP Mapping:** N/A — AI-Augmented Methodology
> **OWASP Top 10:** N/A
> **CWE:** N/A
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

A typical fuzzing campaign produces thousands to hundreds of thousands of HTTP responses. Manually reviewing each for anomalies is impractical. Traditional filtering — by status code, response size, or word count — catches obvious differences but misses subtle anomalies that indicate exploitable behavior.

Machine learning provides a systematic approach. By learning what "normal" responses look like, ML models automatically flag deviations from the baseline, reducing manual review from thousands of responses to dozens of high-confidence anomalies.

| Challenge | Traditional Filtering | ML-Based Analysis |
|-----------|----------------------|-------------------|
| Volume | Manual review of thousands | Automated scoring of all responses |
| Subtle anomalies | Fixed thresholds miss edge cases | Statistical detection of outliers |
| Multi-dimensional | Filter on one metric at a time | Considers all features simultaneously |
| Adaptability | Rules must be manually tuned | Model learns from application behavior |

The tools are lightweight and free. scikit-learn handles all ML, pandas manages data, and models train in seconds on a standard laptop. No GPUs needed.

```bash
pip install scikit-learn pandas numpy matplotlib requests
```

---

## Technical Deep-Dive

### Feature Extraction from HTTP Responses

Each HTTP response should be transformed into a numerical feature vector. The quality of anomaly detection depends entirely on these features.

```python
import pandas as pd
import numpy as np
import re

def extract_features(response):
    """Extract ML-ready features from an HTTP response."""
    body = response.text
    headers = dict(response.headers)
    return {
        'status_code': response.status_code,
        'size': len(response.content),
        'time_ms': response.elapsed.total_seconds() * 1000,
        'header_count': len(headers),
        'word_count': len(body.split()),
        'line_count': body.count('\n') + 1,
        'unique_word_count': len(set(body.lower().split())),
        'tag_count': len(re.findall(r'<[^>]+>', body)),
        'has_set_cookie': int('Set-Cookie' in headers),
        'has_redirect': int(response.status_code in [301, 302, 307, 308]),
        'has_error_keyword': int(any(kw in body.lower() for kw in [
            'error', 'exception', 'traceback', 'fatal', 'syntax', 'warning'])),
        'has_stack_trace': int(bool(re.search(r'at \w+\.\w+\(.*:\d+\)', body))),
        'has_sql_error': int(any(kw in body.lower() for kw in [
            'sql', 'mysql', 'postgresql', 'oracle', 'syntax error'])),
        'has_path_disclosure': int(bool(re.search(r'[/\\](?:home|var|usr|www|etc|Users)[/\\]', body))),
        'unique_word_ratio': len(set(body.lower().split())) / max(len(body.split()), 1),
    }
```

**Extracting features from ffuf JSON output:**

```python
import json

def load_ffuf_results(filepath):
    """Parse ffuf JSON output into feature DataFrames."""
    with open(filepath) as f:
        data = json.load(f)
    records = []
    for result in data.get('results', []):
        records.append({
            'payload': result.get('input', {}).get('FUZZ', ''),
            'status_code': result.get('status', 0),
            'size': result.get('length', 0),
            'time_ms': result.get('duration', 0) / 1_000_000,
            'word_count': result.get('words', 0),
            'line_count': result.get('lines', 0),
        })
    return pd.DataFrame(records)
```

### Baseline Building

Before detecting anomalies, the model needs to understand "normal." Collect 50-100 normal responses by sending benign requests to the target.

```python
import requests

def build_baseline(target_url, sample_count=100):
    benign_inputs = ['test', 'hello', 'search', 'page1', 'info', 'about', 'home', 'user']
    baseline = []
    for i in range(sample_count):
        word = benign_inputs[i % len(benign_inputs)]
        try:
            resp = requests.get(target_url.replace('FUZZ', word), timeout=10)
            features = extract_features(resp)
            features['payload'] = word
            baseline.append(features)
        except requests.RequestException:
            continue
    return pd.DataFrame(baseline)
```

### Unsupervised Learning Approaches

Unsupervised methods require no labeled data — they learn the structure of normal responses and flag deviations. Ideal for fuzzing where pre-labeled training data rarely exists.

#### Isolation Forest

The single best algorithm for fuzzing anomaly detection. It randomly partitions data; anomalies are easier to isolate and require fewer partitions. Robust to small training sets typical in fuzzing.

```python
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

feature_columns = ['status_code', 'size', 'time_ms', 'word_count', 'line_count',
                   'header_count', 'has_error_keyword', 'has_stack_trace',
                   'has_sql_error', 'has_path_disclosure']

scaler = StandardScaler()
baseline_scaled = scaler.fit_transform(baseline_df[feature_columns])
fuzzing_scaled = scaler.transform(fuzzing_df[feature_columns])

clf = IsolationForest(contamination=0.05, n_estimators=200, random_state=42)
clf.fit(baseline_scaled)

fuzzing_df['anomaly_score'] = clf.decision_function(fuzzing_scaled)
fuzzing_df['is_anomaly'] = clf.predict(fuzzing_scaled)  # 1 = normal, -1 = anomaly
anomalies = fuzzing_df[fuzzing_df['is_anomaly'] == -1].sort_values('anomaly_score')
```

**Tuning contamination:** 0.01 for very selective (large datasets), 0.05 as balanced default, 0.10 for permissive/exploratory analysis.

#### DBSCAN Clustering

Groups similar responses into clusters. Unclustered responses (label -1) are noise/anomalies. Unlike k-means, DBSCAN does not require specifying cluster count in advance.

```python
from sklearn.cluster import DBSCAN

scaler = StandardScaler()
X_scaled = scaler.fit_transform(fuzzing_df[feature_columns])

clustering = DBSCAN(eps=0.5, min_samples=5, metric='euclidean').fit(X_scaled)
fuzzing_df['cluster'] = clustering.labels_
outliers = fuzzing_df[fuzzing_df['cluster'] == -1]

for label in sorted(set(clustering.labels_)):
    cluster = fuzzing_df[fuzzing_df['cluster'] == label]
    name = 'NOISE/OUTLIERS' if label == -1 else f'Cluster {label}'
    print(f"{name}: {len(cluster)} responses, avg size: {cluster['size'].mean():.0f}")
```

**Tuning:** Start with `eps=0.5, min_samples=5`. Too many outliers: increase eps. Too few: decrease eps. Use the k-distance graph to find optimal eps:

```python
from sklearn.neighbors import NearestNeighbors
import matplotlib.pyplot as plt

neighbors = NearestNeighbors(n_neighbors=5).fit(X_scaled)
distances, _ = neighbors.kneighbors(X_scaled)
plt.plot(np.sort(distances[:, -1]))
plt.xlabel('Points (sorted)'); plt.ylabel('5th Nearest Neighbor Distance')
plt.title('k-Distance Graph (elbow = optimal eps)')
plt.savefig('k_distance.png'); plt.close()
```

#### K-Means for Response Categorization

Less useful for anomaly detection but excellent for grouping responses for efficient review.

```python
from sklearn.cluster import KMeans

kmeans = KMeans(n_clusters=5, random_state=42, n_init=10).fit(X_scaled)
fuzzing_df['category'] = kmeans.labels_
distances = kmeans.transform(X_scaled)
fuzzing_df['min_distance'] = distances.min(axis=1)
most_unusual = fuzzing_df.nlargest(20, 'min_distance')  # Furthest from any center
```

#### One-Class SVM

Alternative to Isolation Forest, better for high-dimensional feature spaces but slower.

```python
from sklearn.svm import OneClassSVM
oc_svm = OneClassSVM(kernel='rbf', gamma='scale', nu=0.05)
oc_svm.fit(baseline_scaled)
anomalies = fuzzing_df[oc_svm.predict(fuzzing_scaled) == -1]
```

### Supervised Learning (When Labeled Data Available)

Over multiple engagements, manually label 50-100 responses as interesting/not-interesting. Once you accumulate 200+ labeled examples, supervised methods outperform unsupervised.

```python
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import cross_val_score, train_test_split

X = labeled_df[feature_columns]
y = labeled_df['interesting'].astype(int)
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

clf = RandomForestClassifier(n_estimators=100, random_state=42)
scores = cross_val_score(clf, X_train, y_train, cv=5, scoring='f1')
print(f"Cross-validation F1: {scores.mean():.3f} (+/- {scores.std():.3f})")

clf.fit(X_train, y_train)
# Feature importance reveals which signals matter most
importances = sorted(zip(feature_columns, clf.feature_importances_), key=lambda x: x[1], reverse=True)
for name, imp in importances:
    print(f"  {name}: {imp:.4f}")
```

### Complete Pipeline: Fuzzing Anomaly Detector

```python
#!/usr/bin/env python3
"""fuzzing_anomaly_detector.py - Detect anomalies in fuzzing results using ML."""

import argparse, json, sys
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler

FEATURES = ['status_code', 'size', 'time_ms', 'word_count', 'line_count']

def load_ffuf_json(filepath):
    with open(filepath) as f:
        data = json.load(f)
    records = []
    for r in data.get('results', []):
        records.append({
            'payload': r.get('input', {}).get('FUZZ', ''), 'url': r.get('url', ''),
            'status_code': r.get('status', 0), 'size': r.get('length', 0),
            'time_ms': r.get('duration', 0) / 1_000_000,
            'word_count': r.get('words', 0), 'line_count': r.get('lines', 0),
        })
    return pd.DataFrame(records)

def detect_anomalies(df, baseline_count=50, contamination=0.05):
    available = [c for c in FEATURES if c in df.columns]
    baseline_count = min(baseline_count, max(10, len(df) // 3))
    scaler = StandardScaler()
    X = df[available].fillna(0).values
    baseline_X = scaler.fit_transform(X[:baseline_count])
    all_X = scaler.transform(X)

    iso = IsolationForest(contamination=contamination, n_estimators=200, random_state=42)
    iso.fit(baseline_X)
    df['anomaly_score'] = iso.decision_function(all_X)
    df['is_anomaly'] = iso.predict(all_X)

    db = DBSCAN(eps=0.5, min_samples=3).fit(all_X)
    df['cluster'] = db.labels_
    return df

def main():
    parser = argparse.ArgumentParser(description='ML anomaly detection for fuzzing')
    parser.add_argument('--input', required=True, help='ffuf JSON output file')
    parser.add_argument('--baseline-count', type=int, default=50)
    parser.add_argument('--contamination', type=float, default=0.05)
    parser.add_argument('--output', default='anomalies.json')
    args = parser.parse_args()

    df = load_ffuf_json(args.input)
    print(f"[+] Loaded {len(df)} responses", file=sys.stderr)
    df = detect_anomalies(df, args.baseline_count, args.contamination)

    anomalies = df[df['is_anomaly'] == -1].sort_values('anomaly_score')
    noise = df[df['cluster'] == -1]
    print(f"[+] Isolation Forest anomalies: {len(anomalies)}", file=sys.stderr)
    print(f"[+] DBSCAN noise points: {len(noise)}", file=sys.stderr)

    for _, row in anomalies.head(15).iterrows():
        print(f"  Score: {row['anomaly_score']:.4f} | Status: {int(row['status_code'])} | "
              f"Size: {int(row['size'])} | Payload: {str(row.get('payload',''))[:60]}", file=sys.stderr)

    if len(anomalies) > 0:
        with open(args.output, 'w') as f:
            json.dump(anomalies.to_dict(orient='records'), f, indent=2, default=str)
        print(f"[+] Written to {args.output}", file=sys.stderr)

if __name__ == '__main__':
    main()
```

**Usage:**

```bash
ffuf -u https://target.com/api?q=FUZZ -w wordlist.txt -o results.json -of json
python3 fuzzing_anomaly_detector.py --input results.json --baseline-count 50 --output anomalies.json
```

### Visualization

```python
import matplotlib.pyplot as plt

def plot_anomalies(df, output='fuzzing_scatter.png'):
    fig, axes = plt.subplots(1, 2, figsize=(16, 6))
    scatter = axes[0].scatter(df['size'], df['time_ms'], c=df['anomaly_score'],
                               cmap='RdYlGn', alpha=0.6, s=20)
    axes[0].set_xlabel('Response Size (bytes)'); axes[0].set_ylabel('Response Time (ms)')
    axes[0].set_title('Responses by Anomaly Score (red = anomalous)')
    plt.colorbar(scatter, ax=axes[0], label='Anomaly Score')

    for cluster in sorted(df['cluster'].unique()):
        mask = df['cluster'] == cluster
        label = 'Noise' if cluster == -1 else f'Cluster {cluster}'
        axes[1].scatter(df[mask]['size'], df[mask]['time_ms'], label=label,
                        marker='x' if cluster == -1 else 'o', alpha=0.6, s=20)
    axes[1].set_xlabel('Response Size'); axes[1].set_ylabel('Response Time (ms)')
    axes[1].set_title('DBSCAN Clusters'); axes[1].legend(fontsize=8)
    plt.tight_layout(); plt.savefig(output, dpi=150); plt.close()
```

### Saving and Reusing Models

```python
import joblib

joblib.dump(clf, 'isolation_forest_model.pkl')
joblib.dump(scaler, 'feature_scaler.pkl')

# Reuse on next engagement
clf = joblib.load('isolation_forest_model.pkl')
scaler = joblib.load('feature_scaler.pkl')
new_df['anomaly_score'] = clf.decision_function(scaler.transform(new_df[feature_columns]))
```

### Performance Characteristics

| Operation | 1K responses | 100K responses |
|-----------|-------------|---------------|
| Feature extraction | ~0.5s | ~30s |
| Isolation Forest train + score | ~0.3s | ~7s |
| DBSCAN clustering | ~0.1s | ~10s |
| Total pipeline | ~1s | ~50s |

All operations run on CPU. scikit-learn models are inherently lightweight and suitable for real-time scoring during active fuzzing.

---

## Detection & Mitigation Awareness

ML-augmented analysis is invisible to the target application. The processing occurs entirely on the attacker's machine. Defenders can reduce its effectiveness by:

- **Normalizing error responses:** Identical error pages regardless of failure type eliminates signals ML models exploit
- **Consistent response sizes:** Padding responses to fixed sizes removes size-based anomaly detection
- **Rate limiting:** Reduces volume of responses available for ML training
- **Response jitter:** Random timing delays obscure timing-based features

---

## Cross-References

- [Local LLM-Augmented Fuzzing with Ollama](ollama-fuzzing.md) — Use Ollama for intelligent payload generation and response triage
- [AI Fuzzing Tools and Pipelines](ai-fuzzing-tools-and-pipelines.md) — Complete end-to-end pipeline integrating ML with LLM analysis
- [Response Analysis and Triage](response-analysis-and-triage.md) — Manual response analysis techniques that complement ML approaches

---

## References

- scikit-learn documentation: https://scikit-learn.org/stable/
- Isolation Forest paper: Liu, Ting, Zhou — "Isolation Forest" (ICDM 2008)
- DBSCAN paper: Ester, Kriegel, Sander, Xu — "A Density-Based Algorithm for Discovering Clusters" (KDD 1996)
- ffuf documentation: https://github.com/ffuf/ffuf
- pandas documentation: https://pandas.pydata.org/docs/
