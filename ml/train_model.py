"""
train_model.py
Generates a synthetic labeled dataset and trains ML models for URL threat detection.
Compares Random Forest, Logistic Regression, and XGBoost.
Saves best model as model.pkl.
"""

import os
import pickle
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, classification_report, confusion_matrix
)

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:
    HAS_XGB = False
    print("XGBoost not installed — skipping XGBoost model.")

import sys
sys.path.insert(0, os.path.dirname(__file__))
from feature_extractor import extract_features, get_feature_names

# ── Label mapping ─────────────────────────────────────────────────────────────
LABELS = {0: "Legitimate", 1: "Suspicious", 2: "Malicious"}

# ── Synthetic URL pools ────────────────────────────────────────────────────────
LEGITIMATE_URLS = [
    "https://www.google.com/search?q=python",
    "https://github.com/openai/gpt",
    "https://stackoverflow.com/questions/1234567",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://docs.python.org/3/library/re.html",
    "https://en.wikipedia.org/wiki/Machine_learning",
    "https://www.linkedin.com/in/johndoe",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://twitter.com/OpenAI/status/123456",
    "https://www.microsoft.com/en-us/windows",
    "https://www.apple.com/iphone/",
    "https://www.reddit.com/r/programming",
    "https://news.ycombinator.com",
    "https://medium.com/@author/article-title",
    "https://www.nytimes.com/section/technology",
]

SUSPICIOUS_URLS = [
    "http://login-verify.com/account?user=test",
    "http://secure-update.net/banking/confirm",
    "http://mybank-secure.org/login",
    "http://paypal.secure-login.info/verify",
    "http://account-verify.xyz/signin",
    "http://www.update-account.com/billing",
    "http://amazon-security.net/account/login",
    "http://signin.bank-update.com/verify",
    "http://support-alert.com/account/suspended",
    "http://verify.credential-update.org/login",
    "http://limited-offer.free.win/claim/prize",
    "http://wallet-update.com/confirm/credentials",
    "http://ebay.account-verify.net/login",
    "http://click.reward-win.com/prize?id=123",
    "http://unusual-activity.secure-bank.tk/verify",
]

MALICIOUS_URLS = [
    "http://192.168.1.1/cmd.php?exec=rm+-rf",
    "http://malware-host.xyz/download/trojan.exe",
    "http://phishing-site.tk/login/paypal/verify.php?token=abc",
    "http://10.0.0.1/admin/shell.php?id=1",
    "http://evil.cf/steal/credentials?redirect=http://google.com",
    "http://ransomware.ml/download/payload.zip",
    "http://botnet-cc.ga/command?bot=infected&key=xyz123",
    "http://192.0.2.100/phish/bank/account%20update",
    "http://darkweb-mirror.top/exploit/0day.php",
    "http://free-bitcoin.work/claim?wallet=SEND_COINS_HERE",
    "http://trojan-dropper.click/download?file=update.exe",
    "http://credential-harvester.xyz/fake/login.html",
    "http://sql-inject.gq/vuln.php?id=1'+OR+'1'='1",
    "http://xss-payload.ml/page?q=<script>alert(1)</script>",
    "http://172.16.254.1/c2/exfil?data=passwords.txt",
]


def augment_urls(url_list: list, n: int, noise_level: float = 0.3) -> list:
    """
    Produce n URLs by repeating the base list with small random perturbations
    to the path/query to vary feature values.
    """
    rng = np.random.default_rng(42)
    augmented = []
    for i in range(n):
        base = url_list[i % len(url_list)]
        if rng.random() < noise_level:
            # append a random query param to vary length / character counts
            base += f"&r={rng.integers(1000, 99999)}"
        augmented.append(base)
    return augmented


def build_dataset(n_per_class: int = 500) -> pd.DataFrame:
    """Build a balanced synthetic dataset with extracted URL features."""
    all_urls, all_labels = [], []

    for label, pool in enumerate([LEGITIMATE_URLS, SUSPICIOUS_URLS, MALICIOUS_URLS]):
        urls = augment_urls(pool, n_per_class)
        all_urls.extend(urls)
        all_labels.extend([label] * n_per_class)

    # Extract features for each URL
    records = []
    for url, label in zip(all_urls, all_labels):
        feats = extract_features(url)
        feats['label'] = label
        records.append(feats)

    df = pd.DataFrame(records)
    return df.sample(frac=1, random_state=42).reset_index(drop=True)  # shuffle


def train_and_evaluate():
    print("=" * 60)
    print("  URL Threat Detection — Model Training")
    print("=" * 60)

    # 1. Build dataset
    print("\n[1/5] Building synthetic dataset …")
    df = build_dataset(n_per_class=500)
    print(f"      Dataset shape: {df.shape}")
    print(f"      Label distribution:\n{df['label'].value_counts().rename(LABELS)}")

    feature_cols = [c for c in df.columns if c != 'label']
    X = df[feature_cols].values
    y = df['label'].values

    # 2. Train/test split
    print("\n[2/5] Splitting data (80/20) …")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # 3. Scale features
    scaler = StandardScaler()
    X_train_sc = scaler.fit_transform(X_train)
    X_test_sc  = scaler.transform(X_test)

    # 4. Train models
    print("\n[3/5] Training models …")
    models = {
        "Logistic Regression": LogisticRegression(max_iter=1000, random_state=42),
        "Random Forest":       RandomForestClassifier(n_estimators=200, random_state=42),
    }
    if HAS_XGB:
        models["XGBoost"] = XGBClassifier(
            n_estimators=200, use_label_encoder=False,
            eval_metric='mlogloss', random_state=42
        )

    results = {}
    for name, model in models.items():
        print(f"      Training {name} …", end=" ")
        X_tr = X_train_sc if name == "Logistic Regression" else X_train
        X_te = X_test_sc  if name == "Logistic Regression" else X_test
        model.fit(X_tr, y_train)
        preds = model.predict(X_te)
        acc  = accuracy_score(y_test, preds)
        prec = precision_score(y_test, preds, average='weighted', zero_division=0)
        rec  = recall_score(y_test, preds, average='weighted', zero_division=0)
        f1   = f1_score(y_test, preds, average='weighted', zero_division=0)
        results[name] = {"model": model, "acc": acc, "prec": prec,
                          "rec": rec, "f1": f1,
                          "scaled": name == "Logistic Regression"}
        print(f"Acc={acc:.4f}  F1={f1:.4f}")

    # 5. Compare
    print("\n[4/5] Model comparison:")
    print(f"  {'Model':<25} {'Accuracy':>9} {'Precision':>10} {'Recall':>8} {'F1':>8}")
    print("  " + "-" * 65)
    best_name, best_f1 = None, -1
    for name, r in results.items():
        print(f"  {name:<25} {r['acc']:>9.4f} {r['prec']:>10.4f} "
              f"{r['rec']:>8.4f} {r['f1']:>8.4f}")
        if r['f1'] > best_f1:
            best_f1   = r['f1']
            best_name = name

    print(f"\n  ✓ Best model: {best_name}  (F1 = {best_f1:.4f})")

    # 6. Save best model + scaler + feature list
    print("\n[5/5] Saving artefacts …")
    best = results[best_name]
    output = {
        "model":         best["model"],
        "scaler":        scaler,
        "feature_names": feature_cols,
        "scaled":        best["scaled"],
        "model_name":    best_name,
        "labels":        LABELS,
    }
    out_path = os.path.join(os.path.dirname(__file__), "model.pkl")
    with open(out_path, "wb") as f:
        pickle.dump(output, f)
    print(f"      Saved → {out_path}")
    print("\n  All done! 🚀")
    return out_path


if __name__ == "__main__":
    train_and_evaluate()
