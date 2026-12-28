cat <<'EOF' > /opt/devsecops-ai/install.sh
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/devsecops-ai}"
DB_DIR="${DB_DIR:-/opt/jenkins-sqlite/dbs}"
SCRIPTS_DIR="${SCRIPTS_DIR:-/opt/jenkins-sqlite/scripts}"
REPORTS_DIR="${REPORTS_DIR:-/var/www/html/security}"
DB_PATH="${DB_PATH:-${DB_DIR}/dfos-security.db}"
SCHEMA_PATH="${SCHEMA_PATH:-${SCRIPTS_DIR}/schema.sql}"

SERVICE_USER="${SERVICE_USER:-jenkins}"
DB_GROUP="${DB_GROUP:-jenkins}"
OLLAMA_MODELS="${OLLAMA_MODELS:-gemma2:2b llama3.2:3b gemma3:4b}"

FRESH_DB="${FRESH_DB:-0}"          # 1 = wipe & recreate dfos-security.db
SEED_DEMO="${SEED_DEMO:-0}"        # 1 = insert 1 sample build/finding if empty
INSTALL_OLLAMA="${INSTALL_OLLAMA:-1}"
ENABLE_API_IF_PRESENT="${ENABLE_API_IF_PRESENT:-1}"

log() { echo "[install.sh] $*"; }

# 1. OS packages & directories
log "Installing OS packages..."
sudo apt-get update -y
sudo apt-get install -y python3-venv python3-pip sqlite3 curl git

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  sudo useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

sudo mkdir -p "$APP_DIR" "$DB_DIR" "$SCRIPTS_DIR" "$REPORTS_DIR"
sudo chown -R "${SERVICE_USER}:${DB_GROUP}" "$APP_DIR" /opt/jenkins-sqlite
sudo chmod 775 "$DB_DIR"

# 2. Repo .gitignore hygiene
cat <<'GITEOF' > "${APP_DIR}/.gitignore"
__pycache__/
*.py[cod]
.venv/
*.db
*.db-wal
*.db-shm
_archive/
.env
GITEOF

# 3. Exact 9-table SQLite schema file
cat <<'SQLEOF' > "$SCHEMA_PATH"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS builds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_number INTEGER NOT NULL,
    build_name TEXT NOT NULL,
    branch TEXT NOT NULL,
    status TEXT NOT NULL,
    commit_sha TEXT,
    scan_time TEXT NOT NULL,
    analysis_json TEXT,
    ai_triaged_at TEXT,
    UNIQUE(build_name, build_number)
);

CREATE TABLE IF NOT EXISTS tools (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_key TEXT NOT NULL UNIQUE,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_id INTEGER NOT NULL,
    tool_id INTEGER NOT NULL,
    source_file TEXT NOT NULL,
    findings_count INTEGER NOT NULL DEFAULT 0,
    raw_json TEXT,
    ran_at TEXT NOT NULL,
    UNIQUE(build_id, tool_id, source_file),
    FOREIGN KEY (build_id) REFERENCES builds(id),
    FOREIGN KEY (tool_id) REFERENCES tools(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_id INTEGER NOT NULL,
    tool_id INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    title TEXT,
    location TEXT,
    description TEXT,
    file_path TEXT,
    line INTEGER,
    cwe TEXT,
    cve TEXT,
    cvss REAL,
    epss REAL,
    kev INTEGER DEFAULT 0,
    remediation TEXT,
    ai_triage_summary TEXT,
    UNIQUE(build_id, tool_id, fingerprint),
    FOREIGN KEY (build_id) REFERENCES builds(id),
    FOREIGN KEY (tool_id) REFERENCES tools(id)
);

CREATE TABLE IF NOT EXISTS threat_intel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    item_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT,
    epss REAL,
    kev INTEGER DEFAULT 0,
    published_at TEXT,
    url TEXT,
    summary TEXT,
    fetched_at TEXT NOT NULL,
    cvss REAL,
    UNIQUE(source, item_id)
);

CREATE TABLE IF NOT EXISTS sbom_components (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_id INTEGER NOT NULL,
    tool_key TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT DEFAULT '',
    comp_type TEXT DEFAULT 'library',
    scope TEXT DEFAULT 'not-specified',
    purl TEXT DEFAULT '',
    licenses TEXT DEFAULT '',
    source_file TEXT DEFAULT '',
    is_direct_req INTEGER NOT NULL DEFAULT 0,
    req_constraint TEXT DEFAULT '',
    UNIQUE(build_id, tool_key, name, version, purl)
);

CREATE TABLE IF NOT EXISTS threat_intel_matches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    intel_source TEXT NOT NULL,
    item_id TEXT NOT NULL,
    match_type TEXT NOT NULL,
    matched_target TEXT NOT NULL,
    build_name TEXT,
    build_number INTEGER,
    matched_at TEXT NOT NULL,
    UNIQUE(intel_source, item_id, match_type, matched_target)
);

CREATE TABLE IF NOT EXISTS finding_ai_solutions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_id INTEGER NOT NULL,
    finding_sig TEXT NOT NULL,
    tool TEXT,
    severity TEXT,
    file_path TEXT,
    line_no INTEGER,
    cve TEXT,
    model_used TEXT,
    root_cause TEXT,
    fix_summary TEXT,
    code_patch TEXT,
    verify_step TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(build_id, finding_sig)
);

CREATE INDEX IF NOT EXISTS idx_builds_name_num ON builds(build_name, build_number DESC);
CREATE INDEX IF NOT EXISTS idx_findings_build_sev ON findings(build_id, severity);
CREATE INDEX IF NOT EXISTS idx_ti_source_pub ON threat_intel(source, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_sbom_build ON sbom_components(build_id, tool_key);
SQLEOF

# 4. Fresh or idempotent SQLite DB initialization
if [ "$FRESH_DB" = "1" ]; then
  log "FRESH_DB=1: removing existing DB at $DB_PATH"
  rm -f "$DB_PATH" "${DB_PATH}-wal" "${DB_PATH}-shm"
fi

log "Applying schema to $DB_PATH..."
sqlite3 "$DB_PATH" < "$SCHEMA_PATH"

NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
sqlite3 "$DB_PATH" <<SQL
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', '1');
INSERT OR IGNORE INTO tools (tool_key, first_seen, last_seen) VALUES
  ('psalm', '$NOW_UTC', '$NOW_UTC'),
  ('semgrep', '$NOW_UTC', '$NOW_UTC'),
  ('trivy', '$NOW_UTC', '$NOW_UTC'),
  ('trivy-sbom', '$NOW_UTC', '$NOW_UTC'),
  ('syft-sbom', '$NOW_UTC', '$NOW_UTC'),
  ('gitleaks', '$NOW_UTC', '$NOW_UTC'),
  ('epss-kev', '$NOW_UTC', '$NOW_UTC');
SQL

# 5. Optional demo seed (only when requested and empty)
if [ "$SEED_DEMO" = "1" ]; then
  log "Seeding 1 demo build/finding..."
  sqlite3 "$DB_PATH" <<SQL
INSERT OR IGNORE INTO builds (build_number, build_name, branch, status, commit_sha, scan_time)
VALUES (1, 'dfos-prod', 'main', 'SUCCESS', 'seed0000', '$NOW_UTC');

INSERT OR IGNORE INTO findings (
    build_id, tool_id, fingerprint, rule_id, severity, status, title, location, description, file_path, line
)
SELECT b.id, t.id, 'seed-fp-1', 'php.echoed-request', 'HIGH', 'Open',
       'echoed-request', 'application/controllers/Sample.php:42',
       'User input echoed directly in response.', 'application/controllers/Sample.php', 42
FROM builds b
JOIN tools t ON t.tool_key = 'semgrep'
WHERE b.build_name = 'dfos-prod' AND b.build_number = 1;
SQL
fi

sudo chown "${SERVICE_USER}:${DB_GROUP}" "$DB_PATH" "${DB_PATH}-wal" "${DB_PATH}-shm" 2>/dev/null || true
sudo chmod 664 "$DB_PATH"

# 6. Python virtualenv & dependencies
if [ ! -d "${APP_DIR}/.venv" ]; then
  log "Creating Python virtualenv..."
  python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/pip" install --upgrade pip
if [ -f "${APP_DIR}/requirements.txt" ]; then
  "${APP_DIR}/.venv/bin/pip" install -r "${APP_DIR}/requirements.txt"
else
  "${APP_DIR}/.venv/bin/pip" install streamlit pandas requests
fi

# 7. Ollama install & models
if [ "$INSTALL_OLLAMA" = "1" ] && ! command -v ollama >/dev/null 2>&1; then
  log "Installing Ollama..."
  curl -fsSL https://ollama.com/install.sh | sh
fi
if systemctl list-unit-files | grep -q '^ollama\.service'; then
  sudo systemctl enable --now ollama
  for m in $OLLAMA_MODELS; do
    log "Pulling model: $m"
    ollama pull "$m" || log "WARN: failed to pull $m"
  done
fi

# 8. Compile check + systemd unit & drop-ins
log "Compiling app.py..."
"${APP_DIR}/.venv/bin/python" -m py_compile "${APP_DIR}/app.py"

sudo mkdir -p /etc/systemd/system/devsecops-ui.service.d
cat <<EOF | sudo tee /etc/systemd/system/devsecops-ui.service.d/ollama.conf >/dev/null
[Service]
Environment="OLLAMA_HOST=http://127.0.0.1:11434"
Environment="DFOS_SECURITY_DB=${DB_PATH}"
EOF

cat <<EOF | sudo tee /etc/systemd/system/devsecops-ui.service.d/reports.conf >/dev/null
[Service]
Environment="SECURITY_REPORTS_DIR=${REPORTS_DIR}"
EOF

cat <<EOF | sudo tee /etc/systemd/system/devsecops-ui.service >/dev/null
[Unit]
Description=DevSecOps Dashboard
After=network.target ollama.service
Wants=ollama.service

[Service]
Type=simple
User=${SERVICE_USER}
Group=${DB_GROUP}
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/.venv/bin/streamlit run app.py \\
  --server.address=127.0.0.1 \\
  --server.port=8501 \\
  --server.baseUrlPath=/dashboard \\
  --server.headless=true
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now devsecops-ui

if [ "$ENABLE_API_IF_PRESENT" = "1" ] && systemctl list-unit-files | grep -q '^jenkins-sqlite-api\.service'; then
  sudo systemctl enable --now jenkins-sqlite-api || true
fi

# 9. Final verification
log "Verifying tables and service..."
sqlite3 -readonly -header -column "$DB_PATH" \
  "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"
curl -fsS -I http://127.0.0.1:8501/dashboard | head -n 3 || true
log "Done."
