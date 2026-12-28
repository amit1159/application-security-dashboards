#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/devsecops-ai}"
DB_DIR="${DB_DIR:-/opt/jenkins-sqlite/dbs}"
SCRIPTS_DIR="${SCRIPTS_DIR:-/opt/jenkins-sqlite/scripts}"
REPORTS_DIR="${REPORTS_DIR:-/var/www/html/security}"
DB_PATH="${DB_PATH:-${DB_DIR}/dfos-security.db}"
RBAC_DB_PATH="${RBAC_DB_PATH:-${APP_DIR}/rbac.db}"
SCHEMA_PATH="${SCHEMA_PATH:-${SCRIPTS_DIR}/schema.sql}"

SERVICE_USER="${SERVICE_USER:-jenkins}"
DB_GROUP="${DB_GROUP:-jenkins}"
OLLAMA_HOST_URL="${OLLAMA_HOST_URL:-http://127.0.0.1:11434}"
OLLAMA_MODELS="${OLLAMA_MODELS:-gemma2:2b llama3.2:3b gemma3:4b}"
STREAMLIT_ADDR="${STREAMLIT_ADDR:-127.0.0.1}"
STREAMLIT_PORT="${STREAMLIT_PORT:-8501}"
STREAMLIT_BASE_URL="${STREAMLIT_BASE_URL:-/dashboard}"

FRESH_DB="${FRESH_DB:-0}"              # 1 = wipe & recreate dfos-security.db
SEED_DEMO="${SEED_DEMO:-0}"            # 1 = insert 1 sample build/finding if empty
INSTALL_OLLAMA="${INSTALL_OLLAMA:-1}"
ENABLE_API_IF_PRESENT="${ENABLE_API_IF_PRESENT:-1}"
ARCHIVE_BACKUPS="${ARCHIVE_BACKUPS:-1}"

log()  { echo "[install.sh] $*"; }
warn() { echo "[install.sh][WARN] $*"; }
err()  { echo "[install.sh][ERR ] $*" >&2; }

if [[ "${EUID}" -ne 0 ]]; then
  err "Run as root (e.g. sudo bash /opt/devsecops-ai/install.sh)."
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

# 1. OS packages & directories
log "1/9 Installing OS packages & creating directories..."
apt-get update -qq
apt-get install -y -qq python3-venv python3-pip sqlite3 curl git >/dev/null

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

mkdir -p "$APP_DIR" "$APP_DIR/_archive" "$APP_DIR/assets" "$APP_DIR/.streamlit" \
  "$DB_DIR" "$SCRIPTS_DIR" "$REPORTS_DIR"
chown -R "${SERVICE_USER}:${DB_GROUP}" "$APP_DIR" /opt/jenkins-sqlite
chmod 775 "$DB_DIR"

# 2. Archive stray *.bak.* patch snapshots before deploy/compile
if [[ "$ARCHIVE_BACKUPS" == "1" ]]; then
  shopt -s nullglob
  bak_files=( "${APP_DIR}"/*.bak.* )
  if (( ${#bak_files[@]} > 0 )); then
    BAK_DEST="${APP_DIR}/_archive/backups_$(date +%F_%H%M%S)"
    mkdir -p "$BAK_DEST"
    mv -f "${bak_files[@]}" "$BAK_DEST/"
    chown -R "${SERVICE_USER}:${DB_GROUP}" "$BAK_DEST"
    log "Archived ${#bak_files[@]} backup files to $BAK_DEST"
  fi
  shopt -u nullglob
fi

# 3. Repo .gitignore hygiene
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

# 4. Exact 9-table SQLite schema file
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

# Stop active services before DB touch / WAL checkpoint / ownership normalization
systemctl stop devsecops-ui 2>/dev/null || true

# 5. Fresh or idempotent SQLite DB initialization + all 11 scanners
if [[ "$FRESH_DB" == "1" ]]; then
  log "2/9 FRESH_DB=1: removing existing DB at $DB_PATH"
  rm -f "$DB_PATH" "${DB_PATH}-wal" "${DB_PATH}-shm"
else
  log "2/9 Applying schema to $DB_PATH (non-destructive)..."
fi

sqlite3 "$DB_PATH" < "$SCHEMA_PATH"

NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
sqlite3 "$DB_PATH" <<SQL
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', '1');
INSERT OR IGNORE INTO tools (tool_key, first_seen, last_seen) VALUES
  ('semgrep', '$NOW_UTC', '$NOW_UTC'),
  ('psalm', '$NOW_UTC', '$NOW_UTC'),
  ('syft-sbom', '$NOW_UTC', '$NOW_UTC'),
  ('trivy', '$NOW_UTC', '$NOW_UTC'),
  ('trivy-sbom', '$NOW_UTC', '$NOW_UTC'),
  ('gitleaks', '$NOW_UTC', '$NOW_UTC'),
  ('owasp-zap', '$NOW_UTC', '$NOW_UTC'),
  ('retire-js', '$NOW_UTC', '$NOW_UTC'),
  ('epss-kev', '$NOW_UTC', '$NOW_UTC'),
  ('syft-sbom-cdx', '$NOW_UTC', '$NOW_UTC'),
  ('trivy-sbom-cdx', '$NOW_UTC', '$NOW_UTC');
SQL

# 6. Optional demo seed (only when requested)
if [[ "$SEED_DEMO" == "1" ]]; then
  log "3/9 Seeding 1 demo build/finding..."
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
else
  log "3/9 Skipping demo seed (SEED_DEMO=${SEED_DEMO})."
fi

# 7. Python virtualenv & dependencies
log "4/9 Setting up Python virtualenv & dependencies..."
if [[ ! -d "${APP_DIR}/.venv" ]]; then
  python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/pip" install --upgrade pip -q
if [[ -f "${APP_DIR}/requirements.txt" ]]; then
  "${APP_DIR}/.venv/bin/pip" install -r "${APP_DIR}/requirements.txt" -q
else
  "${APP_DIR}/.venv/bin/pip" install streamlit pandas requests -q
fi

# 8. Non-destructive RBAC DB initialization
log "5/9 Initializing/verifying RBAC database..."
if [[ -f "${APP_DIR}/rbac_db.py" ]]; then
  env PYTHONPATH="${APP_DIR}" RBAC_DB_PATH="${RBAC_DB_PATH}" \
    "${APP_DIR}/.venv/bin/python" -c "from rbac_db import init_rbac_db; init_rbac_db()"
fi

# 9. WAL checkpoint & normalize SQLite + app ownership
log "6/9 Checkpointing WAL & normalizing file ownership..."
for db in "$DB_PATH" "$RBAC_DB_PATH"; do
  if [[ -f "$db" ]]; then
    sqlite3 "$db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
  fi
done
for f in "$DB_PATH" "${DB_PATH}-wal" "${DB_PATH}-shm" "$RBAC_DB_PATH" "${RBAC_DB_PATH}-wal" "${RBAC_DB_PATH}-shm"; do
  if [[ -e "$f" ]]; then
    chown "${SERVICE_USER}:${DB_GROUP}" "$f"
    chmod 664 "$f"
  fi
done
chown -R "${SERVICE_USER}:${DB_GROUP}" "$APP_DIR"

# 10. Ollama install & models
log "7/9 Checking Ollama & models..."
if [[ "$INSTALL_OLLAMA" == "1" ]] && ! command -v ollama >/dev/null 2>&1; then
  curl -fsSL https://ollama.com/install.sh | sh
fi
if systemctl list-unit-files | grep -q '^ollama\.service'; then
  systemctl enable --now ollama
  for _ in $(seq 1 15); do
    curl -sf "${OLLAMA_HOST_URL}/api/tags" >/dev/null 2>&1 && break
    sleep 1
  done
  for m in $OLLAMA_MODELS; do
    log "Pulling model: $m"
    ollama pull "$m" || warn "Failed to pull $m"
  done
fi

# 11. Syntax check across all Python modules
log "8/9 Compiling Python modules..."
PY_TARGETS=()
for mod in app.py auth_gate.py rbac_db.py graph.py auto_triage.py parsers.py scan_json_to_db.py sync_deleted_jobs.py; do
  [[ -f "${APP_DIR}/${mod}" ]] && PY_TARGETS+=( "${APP_DIR}/${mod}" )
done
if (( ${#PY_TARGETS[@]} > 0 )); then
  sudo -u "${SERVICE_USER}" env PYTHONPATH="${APP_DIR}" "${APP_DIR}/.venv/bin/python" -m py_compile "${PY_TARGETS[@]}"
fi

# 12. systemd unit & drop-ins (Ollama + DB + RBAC + Reports)
log "9/9 Writing systemd unit, drop-ins & starting services..."
mkdir -p /etc/systemd/system/devsecops-ui.service.d

cat <<EOF > /etc/systemd/system/devsecops-ui.service.d/ollama.conf
[Service]
Environment="OLLAMA_HOST=${OLLAMA_HOST_URL}"
EOF

cat <<EOF > /etc/systemd/system/devsecops-ui.service.d/db.conf
[Service]
Environment="DFOS_SECURITY_DB=${DB_PATH}"
EOF

cat <<EOF > /etc/systemd/system/devsecops-ui.service.d/rbac.conf
[Service]
Environment="RBAC_DB_PATH=${RBAC_DB_PATH}"
EOF

cat <<EOF > /etc/systemd/system/devsecops-ui.service.d/reports.conf
[Service]
Environment="SECURITY_REPORTS_DIR=${REPORTS_DIR}"
EOF

cat <<EOF > /etc/systemd/system/devsecops-ui.service
[Unit]
Description=DevSecOps Dashboard
After=network.target ollama.service
Wants=ollama.service

[Service]
Type=simple
User=${SERVICE_USER}
Group=${DB_GROUP}
WorkingDirectory=${APP_DIR}
Environment="PYTHONPATH=${APP_DIR}"
ExecStart=${APP_DIR}/.venv/bin/streamlit run app.py \\
  --server.address=${STREAMLIT_ADDR} \\
  --server.port=${STREAMLIT_PORT} \\
  --server.baseUrlPath=${STREAMLIT_BASE_URL} \\
  --server.headless=true
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now devsecops-ui

if [[ "$ENABLE_API_IF_PRESENT" == "1" ]] && systemctl list-unit-files | grep -q '^jenkins-sqlite-api\.service'; then
  systemctl enable --now jenkins-sqlite-api || true
fi

# 13. Final verification
log "Verifying tables and service..."
sqlite3 -readonly -header -column "$DB_PATH" \
  "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"
curl -fsS -I "http://${STREAMLIT_ADDR}:${STREAMLIT_PORT}${STREAMLIT_BASE_URL}" | head -n 3 || true
systemctl status devsecops-ui --no-pager || true
log "Done."
