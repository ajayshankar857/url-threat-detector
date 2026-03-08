"""
feature_extractor.py
Extracts security-relevant features from URLs for ML classification.
"""

import re
import urllib.parse
from urllib.parse import urlparse


# Suspicious keywords commonly found in phishing/malware URLs
SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'secure', 'bank', 'account', 'update', 'confirm',
    'paypal', 'signin', 'password', 'credential', 'wallet', 'billing',
    'support', 'alert', 'suspended', 'unusual', 'limited', 'free', 'win',
    'click', 'prize', 'claim', 'urgent', 'validate', 'ebay', 'amazon'
]

# TLDs often associated with malicious activity
SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click']

# Trusted domains (simplified list)
TRUSTED_DOMAINS = [
    'google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'facebook.com',
    'twitter.com', 'github.com', 'linkedin.com', 'wikipedia.org', 'youtube.com'
]


def has_ip_address(url: str) -> int:
    """Check if URL uses an IP address instead of a domain name."""
    ip_pattern = re.compile(
        r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])'
    )
    return 1 if ip_pattern.search(url) else 0


def count_subdomains(url: str) -> int:
    """Count the number of subdomains."""
    try:
        parsed = urlparse(url if url.startswith('http') else 'http://' + url)
        hostname = parsed.hostname or ''
        parts = hostname.split('.')
        # Subtract domain + TLD (minimum 2 parts)
        return max(0, len(parts) - 2)
    except Exception:
        return 0


def has_suspicious_tld(url: str) -> int:
    """Check if URL uses a suspicious TLD."""
    url_lower = url.lower()
    return 1 if any(url_lower.endswith(tld) or tld + '/' in url_lower for tld in SUSPICIOUS_TLDS) else 0


def count_suspicious_keywords(url: str) -> int:
    """Count suspicious keywords in the URL."""
    url_lower = url.lower()
    return sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)


def has_redirect(url: str) -> int:
    """Detect URL redirect patterns."""
    return 1 if '//' in url[8:] or 'redirect' in url.lower() or 'url=' in url.lower() else 0


def extract_features(url: str) -> dict:
    """
    Extract all security features from a URL.
    Returns a dict of feature_name -> value.
    """
    url = url.strip()

    # Ensure URL has a scheme for parsing
    parsed_url = urlparse(url if url.startswith('http') else 'http://' + url)
    path = parsed_url.path or ''
    query = parsed_url.query or ''
    netloc = parsed_url.netloc or ''

    full_url = url
    url_lower = url.lower()

    features = {
        # === Length-based features ===
        'url_length': len(full_url),
        'domain_length': len(netloc),
        'path_length': len(path),

        # === Character count features ===
        'num_dots': full_url.count('.'),
        'num_hyphens': full_url.count('-'),
        'num_underscores': full_url.count('_'),
        'num_slashes': full_url.count('/'),
        'num_question_marks': full_url.count('?'),
        'num_equals': full_url.count('='),
        'num_at_symbols': full_url.count('@'),
        'num_ampersands': full_url.count('&'),
        'num_percent': full_url.count('%'),
        'num_hash': full_url.count('#'),
        'num_digits': sum(c.isdigit() for c in full_url),

        # === Special structure features ===
        'has_ip_address': has_ip_address(full_url),
        'uses_https': 1 if url_lower.startswith('https') else 0,
        'has_www': 1 if 'www.' in url_lower else 0,
        'num_subdomains': count_subdomains(full_url),
        'has_port': 1 if re.search(r':\d{2,5}', netloc) else 0,
        'has_redirect': has_redirect(full_url),

        # === Threat intelligence features ===
        'has_suspicious_tld': has_suspicious_tld(full_url),
        'num_suspicious_keywords': count_suspicious_keywords(full_url),
        'has_encoded_chars': 1 if '%' in full_url else 0,
        'has_double_slash': 1 if '//' in path else 0,
        'has_at_sign': 1 if '@' in full_url else 0,

        # === Query string features ===
        'query_length': len(query),
        'num_query_params': len(query.split('&')) if query else 0,
    }

    return features


def get_feature_names() -> list:
    """Return the list of feature names in order."""
    sample = extract_features("http://example.com")
    return list(sample.keys())


def features_to_vector(url: str) -> list:
    """Extract features and return as ordered list (for model input)."""
    features = extract_features(url)
    return list(features.values())


if __name__ == '__main__':
    # Quick test
    test_urls = [
        "https://google.com",
        "http://192.168.1.1/login/verify.php?id=123",
        "http://secure-bank-login.tk/verify/account?token=abc123",
        "https://github.com/user/repo",
        "http://paypa1-secure.login.verify.xyz/update/credentials",
    ]

    print(f"{'URL':<60} {'Features'}")
    print("-" * 100)
    for url in test_urls:
        f = extract_features(url)
        print(f"\n{url}")
        print(f"  Length: {f['url_length']}, Dots: {f['num_dots']}, "
              f"IP: {f['has_ip_address']}, HTTPS: {f['uses_https']}, "
              f"Keywords: {f['num_suspicious_keywords']}, "
              f"Subdomains: {f['num_subdomains']}, SuspTLD: {f['has_suspicious_tld']}")
