# Explainable AI-Based Phishing Detection for Zero-Day-Style Threats

A research-oriented cybersecurity system for detecting suspicious email content, malicious URLs, and anomalous network flows using machine-learning models with local explanations.

The project combines three independently trained detection pipelines with a FastAPI backend and a React-based web interface. Its emphasis is not only on classification accuracy, but also on generalization, explainability, reproducibility, and deployment-time safeguards.

The term *zero-day-style* is used deliberately. The system is evaluated on unseen corpora, unseen domains, and unseen attack families to study how well the models generalize beyond their training distributions. It does not claim to identify literal zero-day vulnerabilities or previously unknown exploits with certainty.

---

## 1. Project Overview

The system supports three analysis modes:

### Email phishing detection
- Input: email subject and body
- Model: Logistic Regression
- Representation: body word TF-IDF, body character TF-IDF, subject word TF-IDF
- Explainability: exact linear feature contributions

### URL threat detection
- Input: raw URL
- Model: Random Forest
- Representation: 49 lexical and structural URL features
- Deployment context: Tranco domain reputation
- Research explainability: TreeSHAP

### Network intrusion detection
- Input: 77 CICIDS-style numerical flow features
- Model: LightGBM
- Explainability: native LightGBM additive feature contributions
- Batch support: CSV upload

The web application loads frozen research artifacts and performs inference only. It does not retrain or retune the models.

---

## 2. Research Goal

Conventional cybersecurity ML evaluations can overestimate performance when train and test samples share very similar distributions.

This project therefore evaluates both:

- leakage-controlled benchmark performance;
- generalization under controlled distribution shift.

Generalization is evaluated using:

- Email: leave-one-corpus-out
- URL: unseen registrable domains and a strict external dataset
- Network: leave-one-attack-family-out

The system also validates whether its explanations are faithful by perturbing highly ranked features and measuring whether predictions change more than under random perturbation.

---

## 3. Architecture

```text
React + TypeScript Frontend
            |
            v
       FastAPI Backend
            |
     ---------------------
     |         |         |
     v         v         v
   Email      URL      Network
     |         |         |
     v         v         v
Logistic     Random    LightGBM
Regression   Forest
     |         |         |
     v         v         v
Linear XAI   Tranco    Native
             Context    Additive XAI
```

The deployment preserves the original model thresholds and preprocessing logic used in the research pipeline.

---

## 4. Email Detection

### Input
- `subject`
- `body`

### Feature representation

The stored `ColumnTransformer` creates:

| Feature group | Count |
|---|---:|
| Body word TF-IDF | 50,000 |
| Body character TF-IDF | 80,000 |
| Subject word TF-IDF | 15,000 |
| Total | 145,000 |

### Model
- Logistic Regression
- `C = 4.0`
- Threshold: `0.5332602428201554`
- Class 0: legitimate
- Class 1: phishing

### Benchmark test results

| Metric | Value |
|---|---:|
| Accuracy | 0.993162 |
| Precision | 0.992971 |
| Recall | 0.993902 |
| F1-score | 0.993436 |
| Specificity | 0.992357 |
| False Positive Rate | 0.007643 |
| Balanced Accuracy | 0.993130 |
| MCC | 0.986300 |
| ROC-AUC | 0.999707 |
| PR-AUC | 0.999729 |
| Brier Score | 0.005717 |
| ECE | 0.010465 |

Confusion matrix:

```text
TN = 5843
FP = 45
FN = 39
TP = 6357
```

### Leave-one-corpus-out results

| Held-out corpus | F1 |
|---|---:|
| CEAS_08 | 0.883289 |
| Enron | 0.839690 |
| Ling | 0.836893 |
| SpamAssassin | 0.891553 |

Macro F1: `0.862856`

### Explainability

Email explanations use:

```text
contribution_j = x_j * beta_j
```

where `x_j` is the TF-IDF value and `beta_j` is the Logistic Regression coefficient.

Positive values push toward phishing. Negative values push toward legitimate.

This is an exact linear attribution and is not described as SHAP.

---

## 5. URL Detection

### Input
A raw URL string.

### Frozen feature extractor

The deployment uses:

```text
backend/model_artifacts/url_feature_extractor.py
```

The extractor produces 49 features in a fixed order, including:

- URL, hostname, path, query, and fragment lengths
- path segment count
- query parameter count
- subdomain count
- hostname label count
- hostname digit and letter ratios
- entropy measures
- IP hostname detection
- punycode detection
- punctuation counts
- encoded separator counts
- userinfo
- port information
- path extension presence
- suspicious token counts
- longest digit run
- longest alphabetic run
- longest repeated-character run

Scheme-presence artifacts are excluded.

### Model
- Random Forest
- 300 trees
- Maximum depth: 24
- Minimum samples per leaf: 2
- `max_features = sqrt`
- Threshold: `0.29036869035727214`

### Internal unseen-domain evaluation

| Metric | Value |
|---|---:|
| Accuracy | 0.874686 |
| Precision | 0.794177 |
| Recall | 0.813058 |
| F1-score | 0.803507 |
| Specificity | 0.903043 |
| False Positive Rate | 0.096957 |
| Balanced Accuracy | 0.858051 |
| MCC | 0.711641 |
| ROC-AUC | 0.934891 |
| PR-AUC | 0.908706 |

### Strict external PhiUSIIL evaluation

| Metric | Value |
|---|---:|
| Accuracy | 0.335041 |
| Precision | 0.327122 |
| Recall | 0.753402 |
| Specificity | 0.089148 |
| False Positive Rate | 0.910852 |
| ROC-AUC | 0.429207 |
| PR-AUC | 0.381433 |

This result is intentionally retained. It demonstrates severe cross-dataset distribution shift.

### Tranco reputation context

The lexical model produced false positives on well-known benign domains during deployment testing. Instead of hiding or modifying the ML probability, the system adds an independent reputation layer based on a frozen Tranco subset.

The reputation layer:

- leaves the Random Forest probability unchanged;
- checks the parsed registrable domain;
- does not use naive substring matching;
- records whether the ML model and reputation context disagree;
- treats popularity as contextual evidence, not proof of safety.

Example:

```text
Raw ML result: malicious
Domain reputation: highly ranked
Final assessment: low risk or review
Model disagreement: true
```

A deceptive URL such as:

```text
http://google.com@evil-example.xyz/login
```

is evaluated using the real registrable domain:

```text
evil-example.xyz
```

and therefore does not inherit Google's reputation.

### URL explainability

The research pipeline uses TreeSHAP for Random Forest explanations.

TreeSHAP was computationally expensive for this model, so it is not currently run automatically on every web request.

Common high-impact features observed in the research experiments include:

- `longest_repeated_char_run`
- `hostname_dot_count`
- `hostname_label_count`
- `longest_digit_run`
- `subdomain_count`
- `path_length`
- `dot_count`
- `hostname_letter_ratio`
- `path_entropy`
- `registrable_domain_length`

---

## 6. Network Intrusion Detection

### Input
77 numerical CICIDS-style flow features.

Identifier columns are excluded, including:

- Flow ID
- Source IP
- Destination IP
- Timestamp
- Source Port
- Destination Port

### Duplicate and conflict cleaning

```text
Candidate valid rows:       2,827,876
Rows removed for conflicts:    82,704
Exact duplicates removed:     546,786
Final dataset:              2,198,386
```

Strict cleaning exposed large redundancy in several attack families. PortScan, for example, reduced from roughly 158,930 raw rows to 1,850 rows.

### Model
- LightGBM
- 450 estimators
- Learning rate: 0.05
- `num_leaves = 63`
- `min_child_samples = 50`
- Subsample: 0.85
- Column sample: 0.90
- L2 regularization: 1
- Threshold: `0.5251609616964146`

### Benchmark test results

| Metric | Value |
|---|---:|
| Accuracy | 0.999409 |
| Precision | 0.998313 |
| Recall | 0.997819 |
| F1-score | 0.998066 |
| Specificity | 0.999696 |
| False Positive Rate | 0.000304 |
| Balanced Accuracy | 0.998757 |
| MCC | 0.997717 |
| ROC-AUC | 0.999981 |
| PR-AUC | 0.999949 |

Confusion matrix:

```text
TN = 279248
FP = 85
FN = 110
TP = 50315
```

### Leave-one-attack-family-out results

| Held-out family | Recall | F1 |
|---|---:|---:|
| DoS slowloris | 0.920514 | 0.955463 |
| Web Attack Brute Force | 0.866667 | 0.916217 |
| DDoS | 0.634383 | 0.776174 |
| DoS Hulk | 0.587007 | 0.739685 |
| DoS GoldenEye | 0.544544 | 0.703215 |
| DoS Slowhttptest | 0.330528 | 0.495626 |
| PortScan | 0.162162 | 0.273473 |
| FTP-Patator | 0.152588 | 0.263503 |
| SSH-Patator | 0.005281 | 0.010391 |
| Bot | 0.000000 | 0.000000 |

Macro F1: `0.513375`

### Explainability

Network explanations use LightGBM native additive contributions:

```python
classifier.predict(frame, pred_contrib=True)
```

The output contains 77 feature contributions plus one bias term.

For binary classification:

```text
sum(feature contributions) + bias = raw score
sigmoid(raw score) = attack probability
```

The backend verifies this reconstruction numerically.

Positive contributions push toward attack. Negative contributions push toward benign.

### CSV batch mode

CSV uploads support:

- up to 10 MB
- up to 5,000 rows
- all 77 frozen feature columns
- optional extra metadata columns

Missing, non-numeric, NaN, and infinite values are rejected.

Batch results include:

- row count
- benign count
- attack count
- attack rate
- per-row attack probability

Per-row XAI is intentionally omitted in batch mode for performance and response-size reasons.

---

## 7. Explainability Faithfulness

The project evaluates explanations by perturbing influential features and comparing the effect with random perturbation.

### Email

```text
Top-10 XAI flip rate: 0.1107
Random flip rate:     0.0109
```

Directional deletion at top-10:

```text
XAI flip rate:   0.3883
Random flip rate: 0.0550
```

### URL

```text
TreeSHAP top-10 flip rate: 0.51
Random top-10 flip rate:   0.06
```

### Network

```text
XAI top-10 removal flip rate: 0.4805
Random top-10 flip rate:      0.0987
```

These experiments show that the selected explanation features have substantially greater influence on predictions than randomly selected features.

---

## 8. Technology Stack

### Backend
- Python 3.13
- FastAPI
- Pydantic v2
- NumPy
- pandas
- SciPy
- scikit-learn
- LightGBM
- joblib
- tldextract

### Frontend
- React
- TypeScript
- Vite
- Tailwind CSS v4
- Motion
- Lucide React

### Development
- VS Code
- Git
- PowerShell
- Google Colab
- Google Drive

---

## 9. Project Structure

```text
major-project-webapp/
├── backend/
│   ├── app/
│   │   ├── api/routes/
│   │   │   ├── email.py
│   │   │   ├── health.py
│   │   │   ├── network.py
│   │   │   └── url.py
│   │   ├── core/
│   │   │   ├── config.py
│   │   │   └── model_registry.py
│   │   ├── schemas/
│   │   │   ├── email.py
│   │   │   ├── network.py
│   │   │   └── url.py
│   │   ├── services/
│   │   │   ├── domain_reputation.py
│   │   │   ├── email_detector.py
│   │   │   ├── network_detector.py
│   │   │   └── url_detector.py
│   │   └── main.py
│   ├── data/
│   │   ├── network_demo_samples.json
│   │   ├── network_demo_samples.csv
│   │   └── tranco_top_10000.csv
│   ├── model_artifacts/
│   │   ├── email_model.joblib
│   │   ├── network_model.joblib
│   │   ├── url_model.joblib
│   │   ├── network_feature_schema.json
│   │   ├── training_environment.json
│   │   └── url_feature_extractor.py
│   ├── tools/
│   │   └── build_tranco_subset.py
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/client.ts
│   │   ├── components/
│   │   │   ├── EmailAnalyzer.tsx
│   │   │   ├── NetworkAnalyzer.tsx
│   │   │   └── URLAnalyzer.tsx
│   │   ├── types/api.ts
│   │   ├── App.tsx
│   │   ├── index.css
│   │   └── main.tsx
│   ├── package.json
│   └── vite.config.ts
├── .gitignore
├── .gitattributes
└── README.md
```

The serialized `.joblib` models are normally excluded from Git and must be supplied separately.

---

## 10. Backend Setup

From the repository root:

```powershell
cd backend
```

Create the virtual environment:

```powershell
py -3.13 -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
```

Required deployment artifacts:

```text
backend/model_artifacts/email_model.joblib
backend/model_artifacts/url_model.joblib
backend/model_artifacts/network_model.joblib
backend/model_artifacts/url_feature_extractor.py
backend/model_artifacts/network_feature_schema.json
```

Start the backend:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Swagger:

```text
http://127.0.0.1:8000/docs
```

Health endpoint:

```text
http://127.0.0.1:8000/api/health
```

---

## 11. Frontend Setup

From the repository root:

```powershell
cd frontend
npm install
npm run dev
```

Frontend:

```text
http://localhost:5173
```

Production build:

```powershell
npm run build
```

Compiled output:

```text
frontend/dist/
```

---

## 12. Running the Full Application

Use two terminals.

### Backend

```powershell
cd C:\Projects\major-project-webapp\backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Frontend

```powershell
cd C:\Projects\major-project-webapp\frontend
npm run dev
```

Then open:

```text
http://localhost:5173
```

---

## 13. API Endpoints

### Health

```http
GET /api/health
```

### Email

```http
POST /api/v1/analyze/email
```

Example:

```json
{
  "subject": "URGENT: Verify your account immediately",
  "body": "Your account has been temporarily suspended. Verify your password and account information immediately."
}
```

### URL

```http
POST /api/v1/analyze/url
```

Example:

```json
{
  "url": "https://example.com/login"
}
```

### Network schema

```http
GET /api/v1/network/schema
```

### Network demo samples

```http
GET /api/v1/network/demo-samples
```

### Network single-flow analysis

```http
POST /api/v1/analyze/network
```

All 77 frozen features are required.

### Network CSV analysis

```http
POST /api/v1/analyze/network/csv
```

Multipart file upload.

---

## 14. Deployment Rules

The application follows these rules:

1. Models are loaded once during FastAPI startup.
2. Models are not loaded on every request.
3. The web application never retrains the research models.
4. Validation-selected thresholds are preserved.
5. Email uses the fitted stored `ColumnTransformer`.
6. URL uses the exact frozen 49-feature extractor.
7. Network input is always reordered to the exact 77-feature model order.
8. Model probabilities are not modified by the frontend.
9. Tranco reputation is a separate contextual signal.
10. CSV Network analysis omits per-row XAI for performance reasons.

---

## 15. Demonstration Workflow

### Email
1. Load the benign example.
2. Show the low phishing probability.
3. Show the strongest local contributions.
4. Load the phishing example.
5. Show the high phishing probability and phishing-driving features.

### URL
1. Analyze a highly ranked benign domain.
2. Show the raw ML result and reputation result separately.
3. Explain any model disagreement.
4. Analyze:
   ```text
   http://google.com@evil-example.xyz/login
   ```
5. Show that the actual registrable domain is `evil-example.xyz`.
6. Show the `has_userinfo` warning.

### Network
1. Load the genuine BENIGN benchmark sample.
2. Show the low attack probability and explanation.
3. Load the genuine ATTACK sample.
4. Show the high attack probability and top feature contributions.
5. Upload `network_demo_samples.csv`.
6. Show one benign and one attack flow in batch results.

---

## 16. Main Research Finding

The main conclusion is that closed-world benchmark performance can significantly overestimate robustness.

Examples:

```text
Email benchmark F1:                  ~0.993
Email leave-one-corpus-out macro F1: ~0.863

URL internal unseen-domain F1:       ~0.804
URL strict external performance:     severe distribution shift

Network benchmark F1:                ~0.998
Network leave-one-family-out macro F1: ~0.513
```

The project therefore treats benchmark performance, generalization, explainability, and deployment safeguards as separate concerns.

---

## 17. Limitations

### Email
Performance may degrade when language, style, or corpus characteristics differ strongly from training data.

### URL
The URL model is lexical/structural. It does not currently use:

- DNS reputation
- TLS certificate intelligence
- page content
- browser behavior
- hosting reputation
- live threat feeds

Its external evaluation shows substantial distribution shift.

Tranco reputation provides context but does not prove that a domain is safe.

### Network
The Network model requires precomputed CICIDS-style flow features. It does not currently capture live traffic or extract flows directly from PCAP files.

Unseen-family evaluation shows that benchmark performance does not guarantee detection of novel attack families.

### Zero-day terminology
The project does not claim literal zero-day exploit detection.

Preferred terminology:

- unseen corpus
- unseen domain
- unseen attack family
- zero-day-style generalization
- distribution-shift evaluation

---

## 18. Security Considerations

This is a research prototype, not a production security gateway.

Recommended precautions:

- do not automatically block traffic based only on one model probability;
- preserve raw ML results when contextual rules affect the final assessment;
- do not treat a popularity ranking as a security guarantee;
- validate uploaded network values;
- reject NaN and infinite values;
- enforce upload limits;
- keep model artifacts read-only;
- never accept arbitrary user-supplied serialized model files.

---

## 19. Research Workspace

The main research workspace is organized as:

```text
Major_Project_Unified/
├── 00_raw_data/
├── 01_splits/
├── 02_features/
├── 03_models/
├── 04_predictions/
├── 05_explainability/
├── 06_perturbation/
├── 07_webapp/
├── 08_paper_results/
├── config/
├── logs/
└── notebooks/
```

Final model artifacts originate from:

```text
03_models/email/email_benchmark_research_model.joblib
03_models/url/url_primary_research_model.joblib
03_models/network/network_primary_research_model.joblib
```

---

## 20. Datasets

### Email
Sources include:
- CEAS_08
- Enron
- Ling
- Nazario
- Nigerian Fraud
- SpamAssassin

After deduplication: approximately 81,888 messages.

### URL
Internal dataset:
- Malicious URLs Dataset

External evaluation:
- PhiUSIIL Phishing URL Dataset

The external dataset is used only for evaluation, not model selection or threshold tuning.

### Network
- CICIDS2017

Strict conflict and duplicate cleaning is applied before model development.

---

## 21. Thresholds

Current research/deployment thresholds:

```text
Email:   0.5332602428201554
URL:     0.29036869035727214
Network: 0.5251609616964146
```

Thresholds are selected using validation data only.

A target-FPR threshold should be described as a threshold selected for that target false-positive rate on the validation set, not as a guaranteed unseen-test false-positive rate.

---

## 22. Future Work

Potential extensions:

- on-demand URL TreeSHAP in the web application;
- hard-negative retraining for URL deployment;
- live network-flow extraction;
- PCAP ingestion;
- CVE/CWE classification;
- uncertainty-aware abstention;
- calibration monitoring;
- natural-language explanation over structured model evidence;
- containerized deployment;
- authentication and stored analysis history.

Any future language-model component should summarize structured evidence rather than replace the security classifiers.

---

## 23. Current Status

```text
Email detection                         Complete
Email local explainability             Complete

URL detection                           Complete
URL reputation/context layer            Complete
URL research TreeSHAP                   Complete
URL TreeSHAP in live web UI             Pending

Network single-flow detection           Complete
Network local explainability            Complete
Network benchmark demo samples          Complete
Network CSV batch analysis              Complete

FastAPI backend                         Complete
React frontend                          Complete
Swagger API documentation               Complete
Local development workflow              Complete
```

---

## 24. Summary

This project combines leakage-controlled model development, distribution-shift evaluation, local explanations, explanation faithfulness testing, deployment safeguards, and a practical web interface.

The strongest finding is that very high benchmark scores do not guarantee strong performance on unseen sources, domains, or attack families. The application is therefore designed to expose model limitations and disagreements rather than present machine-learning predictions as unquestionable security decisions.
