# patchrun-agent

Part of [mikes-agents](../README.md). Applies the OS security updates that [patchwatch](../patchwatch-agent/)
recommends, **with human approval**. patchwatch writes the plan; patchrun carries it out, conservatively.

## Safety model

- **Dry-run by default.** With no `--approve`, patchrun only *simulates* on every host
  (`dnf check-update --security` / `apt-get -s upgrade`, `-security` pocket only) and reports what would change. Nothing is modified.
- **Approval is tied to the plan.** `--approve <token>` actually applies. The token is derived from the latest
  patchwatch report id, so an approval only matches the plan it was issued for — a newer patchwatch plan needs
  a new token. Run a dry-run to see the current token.
- **Security updates only** unless `--all`. It **never reboots** (that's [ops/lab-reboots.sh](../ops/)), but it
  reports which hosts now need one.
- **How each OS is patched:** Rocky uses `dnf update --security`. Ubuntu uses its own `unattended-upgrade`, so each
  host's `Allowed-Origins` applies (the Pis also allow `noble-updates`). Until 2026-12-21 the apt path installed
  *every* pending update, and a failed install was not reported as an error; both are fixed.
- The intentionally-vulnerable lab containers (crAPI/Juice Shop/VAmPI/DVGA) are never touched — this patches
  host OS packages only.

Hosts, order (least-critical first, `.98` last) and OS come from the latest labinventory. After the run the
model writes a plain-English result summary.

## Run

```bash
patchrun                       # dry-run on all hosts; prints the approval token
patchrun --approve <token>     # apply security updates to every host in the plan
patchrun --approve <token> --all --hosts 192.168.1.103,192.168.1.104
```

**Scheduled (unattended), since 2026-12-03:** `patchwatch.service` has the drop-in
`/etc/systemd/system/patchwatch.service.d/10-patchrun.conf` (source: `../patchwatch-agent/patchwatch-onsuccess.conf`)
with `OnSuccess=patchrun.service`. After each successful daily 06:45 patchwatch plan, `patchrun.service` runs
`/usr/local/sbin/patchrun-auto` (source: `patchrun-auto`), which applies that plan's security updates with its token,
with no human approval. It refuses a plan not dated today, and it never reboots.

To stop auto-patching: `sudo rm /etc/systemd/system/patchwatch.service.d/10-patchrun.conf && sudo systemctl daemon-reload`.
Logs: `journalctl -u patchrun.service --since today`. Manual runs (below) still work as before.

## Requirements

Runs in the labagents container as root but SSHes out **as the lab user** (`PATCHRUN_SSH_USER`, default
`mcropsey`); the wrapper mounts `~/.ssh` read-only at `/root/.ssh`. Needs passwordless SSH + `sudo -n` on every
host (same as labinventory/servicemap).

## LiteLLM

Key `PATCHRUN_KEY`, alias `patchrun-agent`, opted out of `basic-safety-filter`. Used only for the post-run
summary; execution itself is deterministic. See [litellm/](../litellm/).

## Reports & Grafana

`/opt/labagents/data/reports/patchrun/`, listed at `:9440/reports/#patchrun`; metrics `mikes_patchrun_*` and
report logs via [agenthub](../agenthub/) (dashboard *Agent Lab · Agents II*).

## Journal email after each run

After every `patchrun.service` run, whether it succeeds or fails, `patchrun-journal-mail.service` emails that
run's full `journalctl -u patchrun.service` output to `MAIL_TO` (added 2026-12-02). The log is inline and attached
as `patchrun-journal.log`, and the subject says `[OK]` or `[FAILED]`. This is separate from patchrun's own summary
email. It reuses the Gmail settings in `/opt/labagents/labagents.env`.

| Repo file | Installed as |
|---|---|
| `patchrun-journal-mail` | `/usr/local/sbin/patchrun-journal-mail` (`--print` to preview without sending) |
| `patchrun-journal-mail.service` | `/etc/systemd/system/patchrun-journal-mail.service` |
| `patchrun-journal-mail.conf` | `/etc/systemd/system/patchrun.service.d/10-journal-mail.conf` (`OnSuccess=`/`OnFailure=`) |

To stop these emails: `sudo rm /etc/systemd/system/patchrun.service.d/10-journal-mail.conf && sudo systemctl daemon-reload`.
If patchwatch itself fails, patchrun doesn't start, so no journal email is sent.
