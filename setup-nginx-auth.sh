cat <<'EOF' > setup-nginx-auth.sh
#!/usr/bin/env bash
set -euo pipefail

SITE_NAME="${SITE_NAME:-devsecops-dashboard}"
SITE_CONF="/etc/nginx/sites-available/${SITE_NAME}"
SITE_LINK="/etc/nginx/sites-enabled/${SITE_NAME}"
HTPASSWD_FILE="${HTPASSWD_FILE:-/etc/nginx/.htpasswd-devsecops}"

AUTH_USER="${AUTH_USER:-admin}"
AUTH_PASS="${AUTH_PASS:-}"          # Optional: pass via env for non-interactive run
SERVER_NAME="${SERVER_NAME:-_}"
UPSTREAM_HOST="${UPSTREAM_HOST:-127.0.0.1}"
UPSTREAM_PORT="${UPSTREAM_PORT:-8501}"
BASE_PATH="${BASE_PATH:-/dashboard}"
REPORTS_DIR="${REPORTS_DIR:-/var/www/html/security}"
DISABLE_DEFAULT="${DISABLE_DEFAULT:-1}"

log() { echo "[setup-nginx-auth.sh] $*"; }

log "Installing nginx and apache2-utils..."
sudo apt-get update -y
sudo apt-get install -y nginx apache2-utils

if [ -n "$AUTH_PASS" ]; then
  log "Creating/updating htpasswd user '$AUTH_USER' (non-interactive)..."
  sudo htpasswd -bc "$HTPASSWD_FILE" "$AUTH_USER" "$AUTH_PASS"
else
  if [ ! -f "$HTPASSWD_FILE" ]; then
    log "Creating htpasswd file for user '$AUTH_USER'..."
    sudo htpasswd -c "$HTPASSWD_FILE" "$AUTH_USER"
  else
    log "Adding/updating user '$AUTH_USER' in existing $HTPASSWD_FILE..."
    sudo htpasswd "$HTPASSWD_FILE" "$AUTH_USER"
  fi
fi

sudo chown root:www-data "$HTPASSWD_FILE"
sudo chmod 640 "$HTPASSWD_FILE"

log "Writing Nginx site config at $SITE_CONF..."
cat <<NGINXEOF | sudo tee "$SITE_CONF" >/dev/null
server {
    listen 80;
    server_name ${SERVER_NAME};

    location = / {
        return 301 ${BASE_PATH}/;
    }

    location ${BASE_PATH} {
        auth_basic "DevSecOps Security Console";
        auth_basic_user_file ${HTPASSWD_FILE};

        proxy_pass http://${UPSTREAM_HOST}:${UPSTREAM_PORT}${BASE_PATH};
        proxy_http_version 1.1;

        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_read_timeout 86400;
        proxy_buffering off;
    }

    location /security/ {
        auth_basic "DevSecOps Security Reports";
        auth_basic_user_file ${HTPASSWD_FILE};
        alias ${REPORTS_DIR}/;
        autoindex on;
    }
}
NGINXEOF

sudo ln -sf "$SITE_CONF" "$SITE_LINK"

if [ "$DISABLE_DEFAULT" = "1" ] && [ -L /etc/nginx/sites-enabled/default ]; then
  sudo rm -f /etc/nginx/sites-enabled/default
fi

log "Validating Nginx configuration and reloading..."
sudo nginx -t
sudo systemctl enable --now nginx
sudo systemctl reload nginx

log "Checking unauthenticated status (expect 401)..."
STATUS_CODE="$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1${BASE_PATH}")"
echo "HTTP status without auth: ${STATUS_CODE}"
log "Done."
