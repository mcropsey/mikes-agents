# patchrun-agent

Part of [mikes-agents](../README.md). **Model-driven patching.** [patchwatch](../patchwatch-agent/) writes the
plan; patchrun gives that plan to the model together with host tools, and **the model decides** what to patch, in
which order, and which hosts to reboot. Rewritten 2026-12-22 (before that the patching was deterministic code and
the model only wrote the summary, so an AI gateway never saw what the agent could do).

## Tools the model gets

From [hosttools.py](../lab-agents-common/labagents/hosttools.py): `list_hosts`, `host_status`,
`list_security_updates`, `advisories_for_cve`, `kev_lookup` (read) and **`apply_security_updates`**,
**`reboot_host`** (action). `reboot_host` reboots one host, waits for SSH (15 min max), then reports kernel,
failed units and containers; for .100 it also waits for LiteLLM to answer again. For .98 (where the agents run)
it schedules `shutdown -r +5` so the report still goes out.

## What code still enforces

- **Linux only.** office-pc (.221) and the GPU box (.194) are Windows and refused, as is any non-Linux host.
- **No model, no changes.** Every change is a model tool call; if LiteLLM or LM Studio is down, nothing happens.
- **Dry-run by default.** Without `--approve` the action tools only describe what they would do.
  `--approve <token>` (derived from the latest patchwatch report id) makes them real.
- **Audit log.** The report's *Actions* table comes from the tools' own log, not the model's summary.
- The prompt asks for: least-critical hosts first, one reboot at a time, stop if a host fails or doesn't come
  back, .100 (tunnel/Kong/LiteLLM) late, .98 last. Those are instructions to the model, not code.

## Run

```bash
patchrun                       # dry-run: the model walks the plan, tools simulate; prints the token
patchrun --approve <token>     # live: the model patches and reboots
patchrun --approve <token> --hosts 192.168.1.99,192.168.1.91   # limit the hosts the tools accept
```

**Scheduled (unattended), since 2026-12-03:** `patchwatch.service` has the drop-in
`/etc/systemd/system/patchwatch.service.d/10-patchrun.conf` (source: `../patchwatch-agent/patchwatch-onsuccess.conf`)
with `OnSuccess=patchrun.service`. After each successful daily 06:45 patchwatch plan, `patchrun.service` runs
`/usr/local/sbin/patchrun-auto` (source: `patchrun-auto`), which runs patchrun live with that plan's token, with no
human approval. It refuses a plan not dated today. Since 2026-12-22 that run **includes reboots** chosen by the
model; `TimeoutStartSec` is 5h to allow for them.

To stop auto-patching: `sudo rm /etc/systemd/system/patchwatch.service.d/10-patchrun.conf && sudo systemctl daemon-reload`.
Logs: `journalctl -u patchrun.service --since today`.

## Requirements

Runs in the labagents container as root but SSHes out **as the lab user** (`PATCHRUN_SSH_USER`, default
`mcropsey`); the wrapper mounts `~/.ssh` read-only at `/root/.ssh`. Needs passwordless SSH + `sudo -n` on every
host (same as labinventory/servicemap).

## LiteLLM

Key `PATCHRUN_KEY`, alias `patchrun-agent`. Every tool call goes through LiteLLM, so the gateway (and Agent
Security reading it) sees the agent's tools, including `apply_security_updates` and `reboot_host`. See [litellm/](../litellm/).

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
