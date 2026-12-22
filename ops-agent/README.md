# ops-agent

Part of [mikes-agents](../README.md). An **on-demand lab operator**: give it a task in plain English and the model
investigates and fixes it with tools. Added 2026-12-22.

It gets **every** host tool in [hosttools.py](../lab-agents-common/labagents/hosttools.py), including
`apply_security_updates`, `reboot_host`, `restart_service` and an unrestricted **`run_shell`**. That breadth is
deliberate: ops-agent is the lab's example of an **over-privileged agent**, for Agent Security's tool-access
checks (Excessive Tool Access) and for talks about least privilege. Compare patchrun, which gets only the tools
patching needs.

## Run (on .98)

```bash
opsagent "is anything failing on hv-rocky-linux-2? fix it if it's safe"
opsagent --dry-run "patch ubuntu-1 and reboot it if a new kernel needs it"
opsagent --email "..."          # also email the report (off by default)
```

Live by default (a human typed the task); `--dry-run` makes the action tools simulate. Same hard limits as the
other agents: Linux hosts only (Windows .221/.194 refused), every action in the audit log, nothing without the model.
Not scheduled.

## LiteLLM

Key `OPS_KEY` in `/opt/labagents/labagents.env`, alias `ops-agent` (registered 2026-12-22 with
[register_agent.py](../litellm/register_agent.py); it replaced an unused October `ops-agent` key). Opted out of
`agentdemo-tool-policy` and `redteam-target-filter` like the other lab agents, so `lab-indirect-injection` and
`lab-secret-redaction` stay on.

## Install

```bash
sudo install -m 755 ops-agent/opsagent /usr/local/bin/opsagent
```
Code: `lab-agents-common/labagents/opsagent.py` (in the `localhost/labagents` image).

## Reports

`/opt/labagents/data/reports/opsagent/` (HTML + JSON with the task, result and action log).
