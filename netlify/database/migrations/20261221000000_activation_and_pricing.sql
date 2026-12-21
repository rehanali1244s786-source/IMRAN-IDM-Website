-- New Netlify Database installation; existing deployments remain untouched.
CREATE TABLE IF NOT EXISTS licenses (
  id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, label TEXT NOT NULL,
  customer TEXT NOT NULL, created BIGINT NOT NULL, expires BIGINT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS activations (
  digest TEXT PRIMARY KEY, license_id TEXT NOT NULL REFERENCES licenses(id),
  created BIGINT NOT NULL, last_seen BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS activations_license_idx ON activations(license_id);
CREATE TABLE IF NOT EXISTS sessions (
  digest TEXT PRIMARY KEY, csrf TEXT NOT NULL, expires BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limits (
  scope TEXT NOT NULL, ident TEXT NOT NULL, bucket BIGINT NOT NULL,
  hits INTEGER NOT NULL, expires BIGINT NOT NULL, PRIMARY KEY(scope,ident,bucket)
);
CREATE INDEX IF NOT EXISTS rate_limits_expiry ON rate_limits(expires);
CREATE TABLE IF NOT EXISTS storefront (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fx_refresh (id INTEGER PRIMARY KEY, next_attempt BIGINT NOT NULL);
INSERT INTO fx_refresh(id,next_attempt) VALUES(1,0) ON CONFLICT(id) DO NOTHING;
