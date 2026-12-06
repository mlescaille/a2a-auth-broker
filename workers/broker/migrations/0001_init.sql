CREATE TABLE IF NOT EXISTS trust_domains (
  domain TEXT PRIMARY KEY,
  trust_level TEXT NOT NULL,
  min_crypto_tier TEXT NOT NULL,
  max_hop_depth INTEGER NOT NULL,
  allow_write_scopes INTEGER NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  origin TEXT UNIQUE NOT NULL,
  trust_domain TEXT NOT NULL,
  role TEXT NOT NULL,
  revocation_mode TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  cached_jwks_json TEXT,
  cached_card_json TEXT,
  discovered_at TEXT
);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  effect TEXT NOT NULL,
  description TEXT NOT NULL,
  caller_pattern TEXT NOT NULL,
  target_pattern TEXT NOT NULL,
  allowed_scopes_json TEXT,
  forbid_write_scopes INTEGER NOT NULL DEFAULT 0,
  max_hop_depth INTEGER,
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  event_type TEXT NOT NULL,
  decision TEXT NOT NULL,
  code TEXT NOT NULL,
  txn TEXT NOT NULL,
  jti TEXT NOT NULL,
  caller_agent TEXT NOT NULL,
  target_agent TEXT NOT NULL,
  sub TEXT NOT NULL,
  alg TEXT NOT NULL,
  hop INTEGER NOT NULL,
  details_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_txn ON audit_events(txn);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
  seq INTEGER PRIMARY KEY,
  head_hash TEXT NOT NULL,
  event_count INTEGER NOT NULL,
  iat INTEGER NOT NULL,
  checkpoint_jwt TEXT NOT NULL
);
