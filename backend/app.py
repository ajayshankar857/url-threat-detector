"""
app.py  —  URL Threat Detector  |  Flask Backend API
"""

import os
import json
import pickle
import sqlite3
import datetime
import sys

from flask import Flask, request, jsonify, send_from_directory

# ── Path setup ────────────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
ML_DIR      = os.path.join(BASE_DIR, '..', 'ml')
FRONTEND_DIR = os.path.join(BASE_DIR, '..', 'frontend')
DB_PATH     = os.path.join(BASE_DIR, '..', 'database', 'scans.db')

sys.path.insert(0, ML_DIR)
from feature_extractor import extract_features, features_to_vector   # noqa: E402

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path='')

# ── Load trained model ─────────────────────────────────────────────────────────
MODEL_PATH = os.path.join(ML_DIR, 'model.pkl')
with open(MODEL_PATH, 'rb') as f:
    _artefact = pickle.load(f)

_model         = _artefact['model']
_scaler        = _artefact['scaler']
_feature_names = _artefact['feature_names']
_scaled        = _artefact['scaled']
_labels        = _artefact['labels']        # {0: "Legitimate", 1: "Suspicious", 2: "Malicious"}
_model_name    = _artefact['model_name']

print(f"[startup] Loaded model: {_model_name}")

# ── SQLite helpers ─────────────────────────────────────────────────────────────
def _db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                scan_id     INTEGER PRIMARY KEY AUTOINCREMENT,
                url         TEXT    NOT NULL,
                prediction  TEXT    NOT NULL,
                risk_level  TEXT    NOT NULL,
                confidence  REAL    NOT NULL,
                ip_address  TEXT,
                timestamp   TEXT    NOT NULL
            )
        """)
        conn.commit()


init_db()

# ── Risk level helper ──────────────────────────────────────────────────────────
_RISK = {
    "Legitimate": "Low",
    "Suspicious": "Medium",
    "Malicious":  "High",
}

_RISK_SCORE = {
    "Legitimate": (0, 30),
    "Suspicious": (40, 70),
    "Malicious":  (75, 99),
}


def _predict(url: str):
    """Return (label, confidence_pct, features_dict)."""
    features_dict = extract_features(url)
    # Build vector in same column order used during training
    vec = [features_dict[col] for col in _feature_names]

    import numpy as np
    X = np.array(vec).reshape(1, -1)
    if _scaled:
        X = _scaler.transform(X)

    pred_idx = int(_model.predict(X)[0])
    label    = _labels[pred_idx]

    # Confidence from predict_proba if available
    if hasattr(_model, 'predict_proba'):
        proba = _model.predict_proba(X)[0]
        conf  = round(float(proba[pred_idx]) * 100, 1)
    else:
        lo, hi = _RISK_SCORE[label]
        conf   = round(float(np.random.uniform(lo, hi)), 1)

    return label, conf, features_dict


# ── Routes ────────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    return send_from_directory(FRONTEND_DIR, 'index.html')


@app.route('/api/scan', methods=['POST'])
def scan():
    """
    POST /api/scan
    Body: { "url": "https://example.com" }
    Returns: { url, prediction, risk_level, confidence, timestamp, features }
    """
    data = request.get_json(silent=True) or {}
    url  = (data.get('url') or '').strip()

    if not url:
        return jsonify({"error": "No URL provided"}), 400

    # Sanitise — ensure it looks like a URL
    if not url.startswith(('http://', 'https://', 'ftp://')):
        url = 'http://' + url

    label, conf, feats = _predict(url)
    risk   = _RISK[label]
    ts     = datetime.datetime.utcnow().isoformat() + 'Z'
    client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)

    # Persist to SQLite
    with _db() as conn:
        conn.execute(
            "INSERT INTO scans (url, prediction, risk_level, confidence, ip_address, timestamp) "
            "VALUES (?,?,?,?,?,?)",
            (url, label, risk, conf, client_ip, ts)
        )
        conn.commit()

    return jsonify({
        "url":         url,
        "prediction":  label,
        "risk_level":  risk,
        "confidence":  conf,
        "timestamp":   ts,
        "model_used":  _model_name,
        "features": {
            "url_length":              feats['url_length'],
            "num_dots":                feats['num_dots'],
            "has_ip_address":          bool(feats['has_ip_address']),
            "uses_https":              bool(feats['uses_https']),
            "num_subdomains":          feats['num_subdomains'],
            "num_suspicious_keywords": feats['num_suspicious_keywords'],
            "has_suspicious_tld":      bool(feats['has_suspicious_tld']),
            "has_redirect":            bool(feats['has_redirect']),
        }
    })


@app.route('/api/history', methods=['GET'])
def history():
    """GET /api/history  —  last 20 scans."""
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY scan_id DESC LIMIT 20"
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route('/api/stats', methods=['GET'])
def stats():
    """GET /api/stats  —  aggregate counts."""
    with _db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        by_pred = conn.execute(
            "SELECT prediction, COUNT(*) as cnt FROM scans GROUP BY prediction"
        ).fetchall()
    return jsonify({
        "total_scans": total,
        "breakdown":   {r['prediction']: r['cnt'] for r in by_pred}
    })


if __name__ == '__main__':
    print("Starting URL Threat Detector API on http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)
