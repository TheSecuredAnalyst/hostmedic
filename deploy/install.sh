#!/usr/bin/env bash
# Install hostmedic system-wide. Run: sudo ./deploy/install.sh   (from the repo root)
#   --no-services   install/repair the program only; don't enable the watch service or weekly timer
set -euo pipefail
SERVICES=1
[[ "${1:-}" == "--no-services" ]] && SERVICES=0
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
# Named password prompt for pkexec (used by the hostwatch page's admin clean-ups)
install -m 644 "$SRC/deploy/org.hostmedic.run.policy" /usr/share/polkit-1/actions/org.hostmedic.run.policy
systemctl daemon-reload
if (( SERVICES )); then
  systemctl enable --now hostmedic-watch.service hostmedic-checkup.timer
else
  echo "program installed; services left as they were (--no-services)"
fi
echo
/usr/local/bin/hostmedic sensors || true
echo
echo "installed. status: systemctl status hostmedic-watch  |  logs: journalctl -u hostmedic-watch -f"
