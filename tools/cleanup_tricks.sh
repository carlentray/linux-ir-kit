#!/bin/bash
# Removes everything plant_tricks.sh created (practice VM only).
[ "${1:-}" = "--yes-this-is-a-practice-vm" ] || { echo "usage: $0 --yes-this-is-a-practice-vm"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
if command -v crontab >/dev/null 2>&1; then crontab -l 2>/dev/null | grep -v 'art-evil.sh' | crontab - 2>/dev/null || crontab -r 2>/dev/null
elif [ -f /var/spool/cron/crontabs/root ]; then sed -i '/art-evil.sh/d' /var/spool/cron/crontabs/root; fi
[ -d /run/systemd/system ] && systemctl stop art-timer.timer art-systemd-service.service art-transient.timer art-transient.service 2>/dev/null
rm -f /run/systemd/transient/art-transient.timer /run/systemd/transient/art-transient.service
for pf in /tmp/art-c2.pid /tmp/art-listener.pid; do
  [ -f "$pf" ] && kill "$(cat "$pf")" 2>/dev/null || true
done
rm -f /etc/cron.daily/art-cron-script \
      /etc/systemd/system/art-timer.service /etc/systemd/system/art-timer.timer \
      /etc/systemd/system/art-systemd-service.service \
      /etc/systemd/system/timers.target.wants/art-timer.timer \
      /etc/systemd/system/multi-user.target.wants/art-systemd-service.service \
      /tmp/art-* 
[ -d /run/systemd/system ] && systemctl daemon-reload
[ -f /root/.ssh/authorized_keys ] && sed -i '/atomic-red-team-test/d' /root/.ssh/authorized_keys
[ -f /root/.bashrc ] && sed -i '/Atomic Red Team T1546.004/d' /root/.bashrc
[ -f /root/.bash_history ] && sed -i '/art-history-trick/d' /root/.bash_history
[ -f /var/log/auth.log ] && sed -i '/198\.51\.100\.250/d' /var/log/auth.log
id evil_user >/dev/null 2>&1 && userdel evil_user
echo "[cleanup] done"
