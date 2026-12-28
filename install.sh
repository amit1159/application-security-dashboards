#!/usr/bin/env bash
set -Eeuo pipefail

# Install/update the DevSecOps AI dashboard using this repository layout:
# /opt/devsecops-ai/
#   .streamlit/ assets/ sqlite/
#   app.py auto_triage.py graph.py parsers.py scan_json_to_db.py
#   requirements.txt install.sh
#
# The existing operational database is kept outside the Git repository by default.
# This installer never deletes the database and never pulls Ollama models by default.

APP_DIR="${APP_DIR:-/opt/devsecops-ai}"
SQLITE_SCRIPTS_DIR="${SQLITE_SCRIPTS_DIR:-${APP_DIR}/sqlite}"
DB_DIR="${DB_DIR:-/opt/jenkins-sqlite/dbs}"
DB_PATH="${DB_PATH:-${DB_DIR}/dfos-security.db}"
REPORTS_DIR="${REPORTS_DIR:-/var/www/html/security}"

SERVICE_USER="${SERVICE_USER:-jenkins}"
SERVICE_GROUP="${SERVICE_GROUP:-jenkins}"

INSTALL_OLLAMA="${INSTALL_OLLAMA:-0}"
PULL_OLLAMA_MODELS="${PULL_OLLAMA_MODELS:-0}"
OLLAMA_MODELS="${OLLAMA_MODELS:-}"
ENABLE_SQLITE_API="${ENABLE_SQLITE_API:-0}"
SQLITE_API_UNIT="${SQLITE_API_UNIT:-jenkins-sqlite-api.service}"

log() { printf '[devsecops-install] %s\n' "$*"; }
die() { printf '[devsecops-install] ERROR: %s\n' "$*" >&2; exit 1; }

[[ "$EUID" -eq 0 ]] || die "Run as root: sudo bash ${APP_DIR}/install.sh"
[[ -d "$APP_DIR" ]] || die "Application directory not found: $APP_DIR"
[[ -f "$APP_DIR/app.py" ]] || die "app.py not found in $APP_DIR"
[[ -f "$APP_DIR/requirements.txt" ]] || die "requirements.txt not found in $APP_DIR"
[[ -d "$APP_DIR/assets" ]] || log "WARNING: assets/ directory not found."
[[ -d "$APP_DIR/.streamlit" ]] || log "WARNING: .streamlit/ directory not found."
[[ -d "$SQLITE_SCRIPTS_DIR" ]] || die "SQLite scripts directory not found: $SQLITE_SCRIPTS_DIR"

command -v apt-get >/dev/null 2>&1 || die "This installer requires Ubuntu/Debian."

log "Installing system packages..."
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  python3 python3-venv python3-pip sqlite3 curl ca-certificates

# Use existing Jenkins account/group when present. Create only if absent.
if ! getent group "$SERVICE_GROUP" >/dev/null 2>&1; then
  log "Creating system group: $SERVICE_GROUP"
  groupadd --system "$SERVICE_GROUP"
fi

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  log "Creating system user: $SERVICE_USER"
  useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin \
    --gid "$SERVICE_GROUP" "$SERVICE_USER"
fi

if ! id -nG "$SERVICE_USER" | tr ' ' '\n' | grep -Fxq "$SERVICE_GROUP"; then
  usermod -aG "$SERVICE_GROUP" "$SERVICE_USER"
fi

log "Creating database and report directories..."
install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0770 "$DB_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0770 "$REPORTS_DIR"

# Preserve existing .gitignore and add deployment/local-data exclusions.
touch "$APP_DIR/.gitignore"
for rule in \
  '.env' '.env.*' '!.env.example' '*.pem' '*.key' \
  '*.db' '*.db-wal' '*.db-shm' '*.sqlite' '*.sqlite3' \
  '__pycache__/' '*.py[cod]' '.venv/' 'venv/' '_archive/' \
  'sqlite/dbs/'
do
  grep -Fqx "$rule" "$APP_DIR/.gitignore" || printf '%s\n' "$rule" >> "$APP_DIR/.gitignore"
done

# Keep schema.sql with the SQLite integration source files.
SCHEMA_PATH="${SQLITE_SCRIPTS_DIR}/schema.sql"
log "Writing idempotent SQLite schema: $SCHEMA_PATH"
cat > "$SCHEMA_PATH" <<'SQL'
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

CREATE INDEX IF NOT EXISTS idx_builds_name_num
    ON builds(build_name, build_number DESC);
CREATE INDEX IF NOT EXISTS idx_findings_build_sev
    ON findings(build_id, severity);
CREATE INDEX IF NOT EXISTS idx_ti_source_pub
    ON threat_intel(source, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_sbom_build
    ON sbom_components(build_id, tool_key);
SQL

# Initialize or back up the DB before applying the schema. No destructive reset option.
if [[ -f "$DB_PATH" ]]; then
  log "Existing database found. Running quick integrity check..."
  integrity="$(sqlite3 "$DB_PATH" 'PRAGMA quick_check;')" ||
    die "Could not read existing database: $DB_PATH"
  [[ "$integrity" == "ok" ]] || die "SQLite integrity check failed: $integrity"

  backup="${DB_PATH}.preinstall.$(date -u +%Y%m%dT%H%M%SZ).bak"
  log "Creating SQLite backup: $backup"
  sqlite3 "$DB_PATH" ".backup '$backup'"
  chown "$SERVICE_USER:$SERVICE_GROUP" "$backup"
  chmod 0640 "$backup"
else
  log "No existing database found; creating $DB_PATH"
  install -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0660 /dev/null "$DB_PATH"
fi

log "Applying CREATE TABLE IF NOT EXISTS schema..."
sqlite3 "$DB_PATH" < "$SCHEMA_PATH"

NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
sqlite3 "$DB_PATH" <<SQL
PRAGMA foreign_keys = ON;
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

chown "$SERVICE_USER:$SERVICE_GROUP" "$DB_PATH"
chmod 0660 "$DB_PATH"
chown "$SERVICE_USER:$SERVICE_GROUP" "$DB_DIR"
chmod 0770 "$DB_DIR"

log "Creating/updating Python virtual environment..."
if [[ ! -x "$APP_DIR/.venv/bin/python" ]]; then
  python3 -m venv "$APP_DIR/.venv"
fi
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

# Compile the Python files present in the current repository layout.
PY_FILES=(
  "$APP_DIR/app.py"
  "$APP_DIR/auto_triage.py"
  "$APP_DIR/graph.py"
  "$APP_DIR/parsers.py"
  "$APP_DIR/scan_json_to_db.py"
)
for file in "${PY_FILES[@]}"; do
  [[ ! -f "$file" ]] || "$APP_DIR/.venv/bin/python" -m py_compile "$file"
done
while IFS= read -r -d '' file; do
  "$APP_DIR/.venv/bin/python" -m py_compile "$file"
done < <(find "$SQLITE_SCRIPTS_DIR" -maxdepth 1 -type f -name '*.py' -print0)

# The virtualenv is created by root but executed by the dashboard service user.
# Give ownership only of .venv to that account. Leave source/config ownership intact.
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$APP_DIR/.venv"
chmod -R u+rwX,g+rX,o-rwx "$APP_DIR/.venv"

if [[ "$INSTALL_OLLAMA" == "1" ]] && ! command -v ollama >/dev/null 2>&1; then
  log "Installing Ollama..."
  curl -fsSL https://ollama.com/install.sh | sh
fi

if command -v ollama >/dev/null 2>&1; then
  systemctl enable --now ollama || true
  if [[ "$PULL_OLLAMA_MODELS" == "1" ]]; then
    [[ -n "$OLLAMA_MODELS" ]] || die "Set OLLAMA_MODELS when PULL_OLLAMA_MODELS=1."
    for model in $OLLAMA_MODELS; do
      log "Pulling model: $model"
      ollama pull "$model"
    done
  fi
else
  log "Ollama not installed; skipping. Set INSTALL_OLLAMA=1 to install."
fi

log "Creating systemd service for dashboard..."
install -d -m 0755 /etc/systemd/system/devsecops-ui.service.d

cat > /etc/systemd/system/devsecops-ui.service <<EOF
[Unit]
Description=DevSecOps AI Security Dashboard
After=network.target ollama.service

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_GROUP}
WorkingDirectory=${APP_DIR}
Environment="DFOS_SECURITY_DB=${DB_PATH}"
Environment="SECURITY_REPORTS_DIR=${REPORTS_DIR}"
Environment="OLLAMA_HOST=http://127.0.0.1:11434"
ExecStart=${APP_DIR}/.venv/bin/streamlit run app.py --server.address=127.0.0.1 --server.port=8501 --server.baseUrlPath=dashboard --server.headless=true
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now devsecops-ui

if [[ "$ENABLE_SQLITE_API" == "1" ]] &&
   systemctl list-unit-files --type=service --no-legend |
   awk '{print $1}' | grep -Fxq "$SQLITE_API_UNIT"; then
  log "Enabling existing API unit: $SQLITE_API_UNIT"
  systemctl enable --now "$SQLITE_API_UNIT"
else
  log "SQLite API service not enabled (default)."
fi

log "Database tables:"
sqlite3 -readonly -header -column "$DB_PATH" \
  "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"

log "Dashboard service status:"
systemctl --no-pager --full status devsecops-ui || true

log "Installation steps completed."
log "If dashboard is not responding, inspect: journalctl -u devsecops-ui -n 100 --no-pager"
log "Dashboard listens on 127.0.0.1:8501 with base path /dashboard."
