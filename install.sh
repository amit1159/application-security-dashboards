#!/bin/bash
# Run as root from anywhere
set -e
cd /opt/devsecops-ai
id devsecops >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin devsecops
python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt
cat > /etc/systemd/system/devsecops-ui.service <<'UNIT'
[Unit]
Description=DevSecOps Dashboard
After=network.target

[Service]
User=devsecops
SupplementaryGroups=jenkins
Environment=HOME=/tmp
PrivateTmp=true
WorkingDirectory=/opt/devsecops-ai
ExecStart=/opt/devsecops-ai/.venv/bin/streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --server.headless true --browser.gatherUsageStats false
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable devsecops-ui
systemctl restart devsecops-ui
sleep 5
curl -s http://127.0.0.1:8501/_stcore/health; echo
