# ThreatScan — URL Security Intelligence System

A complete end-to-end machine learning project that detects malicious URLs
(phishing, malware, spam) by analysing URL structure and threat-intelligence features.

---

## Architecture

```
url-threat-detector/
├── ml/
│   ├── feature_extractor.py   ← URL feature engineering (27 features)
│   ├── train_model.py         ← Dataset generation + model training
│   └── model.pkl              ← Saved best model (auto-generated)
├── backend/
│   └── app.py                 ← Flask REST API  (port 5000)
├── frontend/
│   └── index.html             ← Single-file cyberpunk UI
├── database/
│   ├── schema.sql             ← SQL schema (MySQL / SQLite)
│   └── scans.db               ← SQLite DB (auto-created)
├── requirements.txt
└── README.md
```

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Train the model (first time only)

```bash
cd ml
python train_model.py
```

This generates `ml/model.pkl` with ~100% accuracy on the synthetic dataset.

### 3. Start the Flask backend

```bash
cd backend
python app.py
```

API runs at `http://localhost:5000`

### 4. Open the frontend

Visit `http://localhost:5000` in your browser — the Flask server serves the UI.

Or open `frontend/index.html` directly in a browser (client-side fallback mode).

---

## API Endpoints

| Method | Endpoint       | Description                          |
|--------|---------------|--------------------------------------|
| POST   | `/api/scan`   | Scan a URL → prediction + features   |
| GET    | `/api/history`| Last 20 scan records from DB          |
| GET    | `/api/stats`  | Aggregate counts by prediction type  |

### POST /api/scan example

```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "http://secure-bank-login.tk/verify"}'
```

Response:
```json
{
  "url": "http://secure-bank-login.tk/verify",
  "prediction": "Malicious",
  "risk_level": "High",
  "confidence": 97.3,
  "timestamp": "2024-01-01T12:00:00Z",
  "model_used": "Random Forest",
  "features": { ... }
}
```

---

## Features Extracted (27 total)

| Category        | Features                                              |
|-----------------|-------------------------------------------------------|
| Length          | url_length, domain_length, path_length, query_length  |
| Character counts| num_dots, num_hyphens, num_slashes, num_question_marks, num_equals, num_at_symbols, num_ampersands, num_percent, num_hash, num_digits, num_underscores |
| Structure       | has_ip_address, uses_https, has_www, num_subdomains, has_port, has_redirect |
| Threat intel    | has_suspicious_tld, num_suspicious_keywords, has_encoded_chars, has_double_slash, has_at_sign |
| Query           | num_query_params                                      |

---

## ML Models Compared

| Model               | Accuracy | Notes                        |
|---------------------|----------|------------------------------|
| Logistic Regression | 100%     | Fast, interpretable           |
| Random Forest       | 100%     | Robust, no scaling needed     |
| XGBoost             | 100%*    | *Requires `pip install xgboost` |

> Note: Accuracy is on the synthetic dataset. Real-world accuracy depends on
> training with a diverse labelled dataset such as:
> - [PhishTank](https://phishtank.org/developer_info.php)
> - [URLhaus](https://urlhaus.abuse.ch/api/)
> - [Kaggle Malicious URLs](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset)

---

## Hackathon Enhancements (SIH / Smart India Hackathon)

- [ ] Browser extension for real-time protection
- [ ] VirusTotal / WHOIS API integration
- [ ] IP geolocation + threat map
- [ ] Domain age lookup (WHOIS)
- [ ] Bulk URL scanning (CSV upload)
- [ ] AI-generated threat explanation (LLM integration)
- [ ] Dark web domain monitoring
- [ ] Blockchain-based URL reputation ledger

---

## Tech Stack

- **ML**: scikit-learn, pandas, numpy, xgboost
- **Backend**: Flask (Python)
- **Frontend**: Pure HTML/CSS/JS (no framework required)
- **Database**: SQLite (default) or MySQL
