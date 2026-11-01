#!/usr/bin/env bash
# Install hostmedic system-wide. Run: sudo ./deploy/install.sh   (from the repo root)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
python3 -m venv --clear /opt/hostmedic   # --clear: rebuild when the system python changes (3.12 -> 3.14 broke it)
/opt/hostmedic/bin/pip install -q --upgrade pip
/opt/hostmedic/bin/pip install -q "$SRC"
/opt/hostmedic/bin/pip install -q --force-reinstall --no-deps "$SRC"   # always pick up local code changes
ln -sf /opt/hostmedic/bin/hostmedic /usr/local/bin/hostmedic
install -d -m 755 /etc/hostmedic /var/lib/hostmedic
install -d -m 1733 /var/lib/hostmedic/inbox     # drop-box for Netdata / OnFailure= triggers
[[ -f /etc/hostmedic/config.yaml ]] || install -m 644 "$SRC/deploy/config.example.yaml" /etc/hostmedic/config.yaml
install -m 644 "$SRC"/deploy/hostmedic-{watch.service,checkup.service,checkup.timer,onfailure@.service} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now hostmedic-watch.service hostmedic-checkup.timer
echo
/usr/local/bin/hostmedic sensors || true
echo
echo "installed. status: systemctl status hostmedic-watch  |  logs: journalctl -u hostmedic-watch -f"
