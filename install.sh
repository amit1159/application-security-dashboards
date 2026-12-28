cat <<'EOF' > /opt/devsecops-ai/install.sh
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/devsecops-ai}"
DB_DIR="${DB_DIR:-/opt/jenkins-sqlite/dbs}"
SCRIPTS_DIR="${SCRIPTS_DIR:-/opt/jenkins-sqlite/scripts}"
REPORTS_DIR="${REPORTS_DIR:-/var/www/html/security}"
DB_PATH="${DB_PATH:-${DB_DIR}/dfos-security.db}"
OLLAMA_MODELS="${OLLAMA_MODELS:-gemma2:2b llama3.2:3b gemma3:4b}"
FRESH_DB="${FRESH_DB:-0}"        # Set FRESH_DB=1 to wipe & recreate dfos-security.db
SEED_DEMO="${SEED_DEMO:-1}"      # Set SEED_DEMO=0 to skip sample row
INSTALL_OLLAMA="${INSTALL_OLLAMA:-1}"
SERVICE_USER="${SERVICE_USER:-${SUDO_USER:-root}}"

log() { echo "[install.sh] $*"; }

# 1. OS packages & directories
log "Installing OS packages and creating directories..."
sudo apt-get update -y
sudo apt-get install -y python3-venv python3-pip sqlite3 curl git
sudo mkdir -p "$APP_DIR" "$DB_DIR" "$SCRIPTS_DIR" "$REPORTS_DIR"
sudo chown -R "${SERVICE_USER}:${SERVICE_USER}" "$APP_DIR" /opt/jenkins-sqlite

# 2. .gitignore hygiene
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

# 3. Fresh SQLite schema (idempotent unless FRESH_DB=1)
if [ "$FRESH_DB" = "1" ]; then
  log "FRESH_DB=1: removing existing DB at $DB_PATH"
  rm -f "$DB_PATH" "${DB_PATH}-wal" "${DB_PATH}-shm"
fi

log "Initializing SQLite schema at $DB_PATH..."
sqlite3 "$DB_PATH" <<'SQL'
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS builds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_name TEXT NOT NULL,
    build_number INTEGER NOT NULL,
    branch TEXT,
    status TEXT,
    build_timestamp TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    UNIQUE(build_name, build_number)
);

CREATE TABLE IF NOT EXISTS tools (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_key TEXT NOT NULL UNIQUE,
    display_name TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_id INTEGER NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
    tool_id INTEGER NOT NULL REFERENCES tools(id),
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    file_path TEXT,
    line INTEGER,
    description TEXT,
    cve_or_rule TEXT,
    fingerprint TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sync_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_path TEXT NOT NULL,
    build_name TEXT,
    build_number INTEGER,
    rows_inserted INTEGER DEFAULT 0,
    status TEXT NOT NULL,
    message TEXT,
    synced_at TEXT DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_findings_build_tool_sev ON findings(build_id, tool_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);

INSERT OR IGNORE INTO tools (tool_key, display_name) VALUES
    ('psalm', 'Psalm SAST'),
    ('semgrep', 'Semgrep SAST'),
    ('trivy', 'Trivy Vulnerability'),
    ('trivy-sbom', 'Trivy SBOM'),
    ('syft-sbom', 'Syft SBOM'),
    ('gitleaks', 'Gitleaks Secrets'),
    ('epss-kev', 'EPSS / KEV Intel');
SQL

# 4. Optional demo seed (only if build has 0 findings)
if [ "$SEED_DEMO" = "1" ]; then
  cat <<'PYEOF' > "${SCRIPTS_DIR}/init_seed_check.py"
import os, sqlite3

db_path = os.environ.get("DB_PATH", "/opt/jenkins-sqlite/dbs/dfos-security.db")
conn = sqlite3.connect(db_path)
cur = conn.cursor()

cur.execute(
    "INSERT OR IGNORE INTO builds (build_name, build_number, branch, status, build_timestamp) VALUES (?, ?, ?, ?, ?)",
    ("dfos-prod", 1, "main", "SUCCESS", "2026-12-28T00:00:00Z"),
)
build_id = cur.execute(
    "SELECT id FROM builds WHERE build_name=? AND build_number=?", ("dfos-prod", 1)
).fetchone()[0]
tool_id = cur.execute("SELECT id FROM tools WHERE tool_key=?", ("semgrep",)).fetchone()[0]

if cur.execute("SELECT COUNT(*) FROM findings WHERE build_id=?", (build_id,)).fetchone()[0] == 0:
    cur.execute(
        """
        INSERT INTO findings (build_id, tool_id, severity, title, file_path, line, description, cve_or_rule, fingerprint)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            build_id,
            tool_id,
            "HIGH",
            "echoed-request",
            "application/controllers/Sample.php",
            42,
            "User input echoed directly in response.",
            "php.lang.security.echoed-request",
            "seed-demo-1",
        ),
    )
conn.commit()
conn.close()
PYEOF
  DB_PATH="$DB_PATH" "${APP_DIR}/.venv/bin/python" "${SCRIPTS_DIR}/init_seed_check.py" 2>/dev/null || true
fi

# 5. Python venv & dependencies
if [ ! -d "${APP_DIR}/.venv" ]; then
  log "Creating virtual environment..."
  python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/pip" install --upgrade pip
if [ -f "${APP_DIR}/requirements.txt" ]; then
  "${APP_DIR}/.venv/bin/pip" install -r "${APP_DIR}/requirements.txt"
else
  "${APP_DIR}/.venv/bin/pip" install streamlit pandas requests
fi

# Seed demo after venv exists so it always runs
if [ "$SEED_DEMO" = "1" ]; then
  DB_PATH="$DB_PATH" "${APP_DIR}/.venv/bin/python" "${SCRIPTS_DIR}/init_seed_check.py"
fi

# 6. Ollama install & model pulls
if [ "$INSTALL_OLLAMA" = "1" ] && ! command -v ollama >/dev/null 2>&1; then
  log "Installing Ollama..."
  curl -fsSL https://ollama.com/install.sh | sh
fi
if systemctl list-unit-files | grep -q '^ollama\.service'; then
  sudo systemctl enable --now ollama
  for m in $OLLAMA_MODELS; do
    log "Pulling Ollama model: $m"
    ollama pull "$m" || log "WARN: failed to pull $m"
  done
fi

# 7. Syntax check + systemd drop-ins + service unit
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

# 8. Smoke checks
log "Running smoke checks..."
curl -fsS -I http://127.0.0.1:8501/dashboard | head -n 3 || true
sqlite3 -readonly -header -column "$DB_PATH" "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;"
log "Setup complete."
