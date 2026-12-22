# ops: one-off lab maintenance scripts

Part of [mikes-agents](../README.md). These are helper scripts used during maintenance, not agents.

| Script | What it does |
|---|---|
| `lab-reboots.sh` | Reboots the Rocky hosts one at a time after patching (order .103 → .104 → .105 → .102 → .100 → .99 → .101 → .98). Skips hosts already on their newest kernel. Before each reboot it records the running containers; afterwards it waits for SSH, then up to 10 min for every container to be running again, and logs failed units. Stops the whole run if a host or its containers don't come back. `.98` (where it runs) reboots last. `DRY_RUN=1` only checks and logs. |
| `monthly-full-update` | **Full** `dnf update` (not just security) + reboot of the Rocky hosts, first Saturday of the month at 02:00. See below. |

## monthly-full-update (added 2026-12-22)

The daily patchrun installs only updates that carry security advisory data. On 2026-12-22 that filter had skipped a
Samba build whose changelog fixes three CVEs, and .98-.102 each had about 250 updates waiting (Rocky 9.8 -> 9.9).

- Order: .103 .104 .105 .99 .102 .101 .100 .98. Hosts that are off are skipped. Ubuntu and the Pis are not included.
- Reboots a host only if packages changed or a newer kernel is waiting, then checks that every enabled service and
  container that was running is running again. **Any failure stops the run**, so later hosts stay untouched.
- No new host is started after 04:45 (the daily agents begin at 05:30). A missed run is not caught up in the daytime.
- `noname-sensor*` packages are excluded: sensors are managed by hand.
- `.98` reboots itself last. `monthly-full-update-resume.service` checks it at the next boot and mails the report.
- A plain script rather than an LLM agent, because LiteLLM runs on .100, which it reboots.

```bash
sudo monthly-full-update --check                     # changes nothing: pending updates per host
sudo systemctl start monthly-full-update.service     # run now (refuses to start a host after 04:45)
sudo systemctl disable --now monthly-full-update.timer   # turn it off
```

Install:

```bash
sudo install -m 755 ops/monthly-full-update /usr/local/sbin/
sudo install -m 644 ops/monthly-full-update*.service ops/monthly-full-update.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now monthly-full-update.timer
sudo systemctl enable monthly-full-update-resume.service
```

Logs: `journalctl -u monthly-full-update -u monthly-full-update-resume` on .98, `/var/log/monthly-full-update-<date>.log`
on each host.

## lab-reboots.sh

Used for the 2026-10-07 security patching, scheduled on .98 as a transient systemd timer:

```bash
sudo systemd-run --uid=mcropsey --setenv=HOME=/home/mcropsey --unit=lab-reboots \
  --on-calendar="2026-10-07 22:05:00 America/Chicago" /bin/bash /home/mcropsey/patching/lab-reboots.sh
```

Needs passwordless SSH + `sudo -n` from mcropsey@.98 to each host. Log: `~/patching/<date>/reboots.log`.
The patching itself was done by hand (`dnf update --security`, apt `-security` pocket); patchwatch only reports.

**2026-12-22:** reboots after patching are now done by patchrun's model (`reboot_host` tool), one host at a time,
.98 last. `lab-reboots.sh` stays as a manual fallback.
