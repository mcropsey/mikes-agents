#!/bin/bash
# Install or update inboxwatch-agent on any systemd Linux host with podman or docker
# (Rocky/RHEL, Ubuntu, Amazon Linux 2023, ...). Idempotent: re-run after editing the code.
#
#   ./install.sh                 build image, install wrapper + timers, enable timers
#   ./install.sh --no-timers     same, but leave the timers disabled (manual runs only)
#
# Secrets are never written by this script. On first install it copies inboxwatch.env.example to
# /opt/inboxwatch/inboxwatch.env (mode 600) and stops so you can fill in LLM_API_KEY and MAIL_PASS.
set -euo pipefail
cd "$(dirname "$0")"
TIMERS=1; [ "${1:-}" = "--no-timers" ] && TIMERS=0

RT=$(command -v podman || command -v docker || true)
if [ -z "$RT" ]; then
  echo "Installing a container runtime..."
  if command -v dnf >/dev/null; then sudo dnf -y install podman
  elif command -v apt-get >/dev/null; then sudo apt-get update && sudo apt-get -y install podman
  else echo "install podman or docker first" >&2; exit 1; fi
  RT=$(command -v podman)
fi

sudo mkdir -p /opt/inboxwatch/app /opt/inboxwatch/data
sudo install -m 644 Containerfile mailbox.py inboxwatch.py /opt/inboxwatch/app/
if [ ! -f /opt/inboxwatch/inboxwatch.env ]; then
  sudo install -m 600 inboxwatch.env.example /opt/inboxwatch/inboxwatch.env
  echo ">> Created /opt/inboxwatch/inboxwatch.env. Fill in LLM_* and MAIL_* (sudo vi), then re-run ./install.sh"
  exit 0
fi
if sudo grep -qE '^(LLM_API_KEY=sk-REPLACE|MAIL_PASS=)$' /opt/inboxwatch/inboxwatch.env; then
  echo ">> /opt/inboxwatch/inboxwatch.env still has placeholders (LLM_API_KEY / MAIL_PASS)" >&2; exit 1
fi

sudo "$RT" build -t localhost/inboxwatch:latest -f /opt/inboxwatch/app/Containerfile /opt/inboxwatch/app
sudo install -m 755 inboxwatch /usr/local/bin/inboxwatch
sudo install -m 644 inboxwatch-triage.service inboxwatch-triage.timer inboxwatch-drill.service inboxwatch-drill.timer \
  /etc/systemd/system/
sudo systemctl daemon-reload
if [ "$TIMERS" = 1 ]; then
  sudo systemctl enable --now inboxwatch-triage.timer inboxwatch-drill.timer
fi
systemctl list-timers 'inboxwatch-*' --no-pager || true
echo ">> Smoke test:  inboxwatch --no-email   and   inboxwatch drill --only direct-override --no-email"
