-- BrandShield / DARKWEBDECT database schema
-- Run with: mysql -u root -p < schema.sql
-- (or: mysql -u root -p brandshield < schema.sql after creating the DB)

CREATE DATABASE IF NOT EXISTS brandshield
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE brandshield;

-- ---------------------------------------------------------------------------
-- TrustedBrands: official domains used for brand-impersonation / lookalike
-- detection (Levenshtein similarity + substring checks in riskEngine.js).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS TrustedBrands (
  id               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  brand_name       VARCHAR(100)  NOT NULL,
  official_domain  VARCHAR(255)  NOT NULL,
  created_at       TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_brand_domain (brand_name, official_domain)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- URLLogs: every evaluation performed by the extension/backend.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS URLLogs (
  id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id      VARCHAR(100)  NULL,
  url          TEXT          NOT NULL,
  risk_score   INT           NOT NULL DEFAULT 0,
  status       ENUM('safe', 'suspicious', 'dangerous') NOT NULL,
  created_at   TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_urllogs_user_id (user_id),
  INDEX idx_urllogs_status (status),
  INDEX idx_urllogs_created_at (created_at)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- ThreatReasons: individual reasons/signals that contributed to a URLLogs
-- entry's score (one-to-many).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ThreatReasons (
  id            BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  url_id        BIGINT UNSIGNED NOT NULL,
  reason        VARCHAR(255)    NOT NULL,
  score_added   INT             NOT NULL DEFAULT 0,
  created_at    TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_threatreasons_url
    FOREIGN KEY (url_id) REFERENCES URLLogs(id)
    ON DELETE CASCADE,
  INDEX idx_threatreasons_url_id (url_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------------
-- Seed data: a starter set of commonly-impersonated brands.
-- Extend this table as needed; official_domain must be the registrable
-- (eTLD+1) domain, lowercase, no scheme/path.
-- ---------------------------------------------------------------------------
INSERT INTO TrustedBrands (brand_name, official_domain) VALUES
  ('google',      'google.com'),
  ('microsoft',   'microsoft.com'),
  ('apple',       'apple.com'),
  ('amazon',      'amazon.com'),
  ('paypal',      'paypal.com'),
  ('facebook',    'facebook.com'),
  ('instagram',   'instagram.com'),
  ('netflix',     'netflix.com'),
  ('chase',       'chase.com'),
  ('bankofamerica','bankofamerica.com'),
  ('wellsfargo',  'wellsfargo.com'),
  ('linkedin',    'linkedin.com'),
  ('dropbox',     'dropbox.com'),
  ('adobe',       'adobe.com'),
  ('coinbase',    'coinbase.com'),
  ('binance',     'binance.com'),
  ('outlook',     'outlook.com'),
  ('yahoo',       'yahoo.com'),
  ('ebay',        'ebay.com'),
  ('steam',       'steampowered.com')
ON DUPLICATE KEY UPDATE brand_name = VALUES(brand_name);
