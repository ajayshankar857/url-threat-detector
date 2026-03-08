-- ============================================================
-- ThreatScan — Database Schema
-- Supports both MySQL and SQLite (SQLite used by default)
-- ============================================================

-- MySQL version (use this if deploying with MySQL)
-- CREATE DATABASE IF NOT EXISTS threatscan CHARACTER SET utf8mb4;
-- USE threatscan;

CREATE TABLE IF NOT EXISTS scans (
    scan_id     INTEGER PRIMARY KEY AUTOINCREMENT,  -- use AUTO_INCREMENT for MySQL
    url         TEXT         NOT NULL,
    prediction  VARCHAR(20)  NOT NULL,    -- 'Legitimate' | 'Suspicious' | 'Malicious'
    risk_level  VARCHAR(10)  NOT NULL,    -- 'Low' | 'Medium' | 'High'
    confidence  REAL         NOT NULL,    -- 0.0 – 100.0
    ip_address  VARCHAR(45),              -- IPv4 or IPv6
    timestamp   TEXT         NOT NULL     -- ISO-8601 UTC
);

-- Index for fast querying by prediction type
CREATE INDEX IF NOT EXISTS idx_prediction ON scans(prediction);
CREATE INDEX IF NOT EXISTS idx_timestamp  ON scans(timestamp);

-- ── Sample queries ─────────────────────────────────────────────────────────
-- Recent 20 scans:
-- SELECT * FROM scans ORDER BY scan_id DESC LIMIT 20;

-- Count by threat type:
-- SELECT prediction, COUNT(*) as cnt FROM scans GROUP BY prediction;

-- High-risk URLs:
-- SELECT url, confidence, timestamp FROM scans
--   WHERE prediction = 'Malicious' ORDER BY confidence DESC LIMIT 10;
