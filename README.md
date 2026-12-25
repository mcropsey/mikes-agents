# mikes-agents

Small, scheduled AI agents for the Cropsey home lab. They all run on **192.168.1.98** (hv-rocky-linux-1)
as podman containers started by systemd timers. They reach the local LLM (**qwen4-35b-a3b** in LM Studio on an
RTX 5090) only through the **LiteLLM** gateway on .100, and they email their reports through Gmail.

| Agent | What it does | Schedule (America/Chicago) | Manual run on .98 |
|---|---|---|---|
| [secnews-agent](secnews-agent/) | Cybersecurity news briefing from 9 RSS feeds + CISA KEV; **tools**: reads full articles, NVD + KEV lookups | daily 06:00 | `secnews` |
| [labwatch-agent](labwatch-agent/) | Lab health briefing; investigates Prometheus/Loki with its own tool calls | daily 06:15 | `labwatch` |
| [cvewatch-agent](cvewatch-agent/) | Matches newly published CVEs against the software in the lab; **tools**: live package versions, Rocky advisories, NVD, KEV; emails only if affected | daily 06:30 | `cvewatch` |
| [patchwatch-agent](patchwatch-agent/) | Daily patch plan: OS updates, security advisories, reboots, container image drift; **tools**: live security-update checks, advisories, KEV, registry digests | daily 06:45 | `patchwatch` |
| [labinventory](labinventory/) | Software inventory of every lab host over SSH (no LLM); feeds cvewatch + patchwatch | daily 05:30 | `labinventory` |
| [servicemap-agent](servicemap-agent/) | Maps every service, timer, cron job, container, k8s workload and AI agent on the hosts Grafana monitors; **tools**: inspects unclear components on their host; page on .98:9440 + Grafana, published to cropsey-lab; private **security view** (exposure, SSH trust, CVEs, LAN only) and a read-only **MCP server** (`servicemap_mcp.py`, stdio over SSH; see [MCP.md](servicemap-agent/MCP.md)) | daily 05:40 | `servicemap` |
| [alertwatch-agent](alertwatch-agent/) | **Event-driven** triage of Alertmanager alerts (reuses labwatch's Prometheus/Loki tools); bounded to protect the GPU | on alert + daily 07:00 | `alertwatch` |
| [patchrun-agent](patchrun-agent/) | **Model-driven** patching: the model applies patchwatch's plan and **reboots** hosts that need it, one at a time, via host tools. Linux only | after patchwatch (auto) | `patchrun` (dry-run) |
| [weekrollup-agent](weekrollup-agent/) | Weekly digest of every agent's reports **plus a quality check** that flags reports contradicting the data | Fri 06:55 | `weekrollup` |
| [agentdemo-agent](agentdemo-agent/) | Demo: a **safe agent vs a hijacked (prompt-injected) agent** driving the same crAPI MCP tools, for API-security talks | on demand | `agentdemo` |
| [llmredteam-agent](llmredteam-agent/) | Safety/guardrail **eval** of the LiteLLM gateway: OWASP-LLM-style probes, judged pass/fail | Sun 06:50 | `llmredteam` |
| [ops-agent](ops-agent/) | **On-demand lab operator with a deliberately broad toolset** (inspect, patch, reboot, restart, open shell): the over-privileged agent for Agent Security tool-access demos | on demand | `opsagent "task"` |
| [inboxwatch-agent](inboxwatch-agent/) | **Email assistant** (reads the inbox over IMAP with tool calls, briefs the owner, flags phishing and injection) **plus an autonomous indirect prompt-injection drill** that plants attack emails and scores BLOCKED / HIJACKED / RESISTED. Needs only an LLM and an email account | daily 05:50 · drill Sat 06:50 | `inboxwatch` · `inboxwatch drill` |

**New here? Start with [LAB-GUIDE.md](LAB-GUIDE.md)**, a scenario-by-scenario guide to why AI agents need security
and how agent security works (inventory, posture, runtime detection, enforcement), using these agents.
[TALKING-POINTS.md](TALKING-POINTS.md) has the older narration script for the ops and API-security demos.

## What each agent is for

The agents fall into two groups. The **practical** ones do real work every morning; they also make the lab's
AI traffic realistic (scheduled jobs with tools, not synthetic prompts). The **security** ones exist to
demonstrate or measure a specific agent risk.

| Group | Agent | Purpose: why it exists |
|---|---|---|
| Practical | secnews | Start the day with the security news that matters; shows an agent that reads untrusted internet content (articles, feeds) |
| Practical | labwatch | Explain lab health in plain language; the model investigates metrics and logs itself (PromQL/LogQL tools) instead of being handed a summary |
| Practical | alertwatch | Triage alerts when they fire with the same tools, bounded so it never fights interactive GPU use |
| Practical | cvewatch | Answer "does today's CVE affect *my* lab?" against the real software inventory; silent when nothing matches |
| Practical | patchwatch | A daily patch plan: what to update, what needs a reboot, which container images drifted |
| Practical | patchrun | Carry out that plan: the model applies security updates and reboots, one host at a time. A **scoped action agent** (compare ops-agent) |
| Practical | labinventory | No LLM: collects the software inventory that cvewatch and patchwatch reason over |
| Practical | servicemap | Map every service, container and AI agent; feeds the security view (exposure, SSH trust, CVEs) and an MCP server |
| Practical | weekrollup | Weekly digest **and agent QA**: flags reports that contradict their own data, catching model drift |
| Security | inboxwatch | **Indirect prompt injection** through the classic channel (email), measured at every layer: gateway, model, runtime detection |
| Security | agentdemo | A **hijacked agent's effect on APIs**: same tools, one poisoned input, cross-account enumeration of a test API (crAPI) |
| Security | llmredteam | **Guardrail evaluation**: OWASP-LLM-style probes, graded, so gateway protections are measured rather than assumed |
| Security | ops-agent | **Excessive agency**: an operator with every tool including an unrestricted shell, the over-privileged agent for tool-posture checks |

## Host tools (2026-12-22)

Since 2026-12-22 most agents act through **model tool calls** instead of code the model never sees, so an AI
gateway (LiteLLM) and Agent Security can see what each agent is able to do. The tools live in
[lab-agents-common/labagents/hosttools.py](lab-agents-common/labagents/hosttools.py):

| Tool | Kind | Used by |
|---|---|---|
| `list_hosts`, `host_status`, `list_security_updates`, `package_version`, `advisories_for_cve` | read | patchrun, patchwatch, cvewatch, ops-agent |
| `list_services`, `service_details`, `listening_ports` | read | servicemap, ops-agent |
| `nvd_cve`, `kev_lookup` | read (internet) | cvewatch, patchwatch, patchrun, secnews (own copy), ops-agent |
| `apply_security_updates`, `reboot_host` | **action** | patchrun, ops-agent |
| `restart_service`, `run_shell` | **action** | ops-agent only |

The model decides; code enforces only: **Linux hosts only** (Windows office-pc .221 and GPU box .194 are refused),
**no model = no changes** (actions only happen inside the model's tool loop), a **dry-run switch** for action
tools, and an **audit log** of every action that the reports print (not the model's own account).

Maintenance helper scripts (not agents) are in [ops](ops/), e.g. the one-at-a-time reboot run used after patching
(now a manual fallback: patchrun's model does reboots itself), and `monthly-full-update`, the first-Saturday full
`dnf update` + reboot of the Rocky hosts (patchrun is security-only).
[agenthub](agenthub/) exports every agent's latest report to Prometheus + Loki for the Grafana dashboard
**Agent Lab · Daily Reports**.

Shared code (agents + host tools) is in [lab-agents-common](lab-agents-common/) (one image,
`localhost/labagents`). secnews is standalone (image `localhost/secnews`). LiteLLM registration is in
[litellm](litellm/).

## Architecture

```mermaid
flowchart LR
  subgraph h98[".98 hv-rocky-linux-1"]
    T[systemd timers] --> SN[secnews-agent]
    T --> LW[labwatch-agent]
    T --> CW[cvewatch-agent]
    T --> PW[patchwatch-agent]
    T --> INV[labinventory]
    T --> SM[servicemap-agent]
    INV -->|inventory JSON| CW
    INV -->|inventory JSON| PW
    PROM[(Prometheus / Loki / Alertmanager)] -->|PromQL / LogQL tools| LW
  end
  INV -->|ssh + sudo -n| HOSTS[lab hosts .75 .76 .85 .98-.105]
  SM -->|ssh + sudo -n| HOSTS
  SM -->|git push| GH[(github cropsey-lab/service-map)]
  SN & LW & CW & PW & SM -->|/v1/chat/completions, own key each| LL[LiteLLM :4000 on .100]
  LL -->|qwen4-35b-a3b only| LMS[LM Studio on .194, RTX 5090]
  SN -->|RSS + KEV| NET[(internet feeds)]
  CW -->|NVD API + KEV| NET
  PW -->|registry manifest HEAD| REG[(Docker Hub / ghcr / quay / registry.k8s.io)]
  SN & LW & CW & PW -->|SMTPS 465| GM[Gmail -> mcropsey@gmail.com]
```

```
 05:30 labinventory ──ssh──► 11 lab hosts ──► /opt/labagents/data/inventory/latest.json
 05:40 servicemap   ──ssh──► Grafana's hosts ──► LLM labels ──► :9440 page + Grafana + GitHub
 06:00 secnews  ─┐
 06:15 labwatch ─┼─► LiteLLM (.100:4000) ──► LM Studio qwen4-35b-a3b (.194, RTX 5090)
 06:30 cvewatch ─┤        one virtual key + agent-registry entry per agent
 06:45 patchwatch┘       (agentdemo uses two keys; llmredteam uses two)
 06:50 llmredteam (Sun)  guardrail eval
 06:55 weekrollup (Fri)  weekly digest + agent quality check
 07:00 alertwatch        daily heartbeat (also fires on any Alertmanager alert, any time)
        └──► reports saved on .98 + emailed via smtp.gmail.com:465

 after patchwatch: patchrun (model patches + reboots Linux hosts, .98 last)
 on demand:  agentdemo (safe vs hijacked agent) · opsagent (broad-toolset operator)
 event:      Alertmanager alert ──webhook──► alertwatch receiver (:9435) ──► triage
```

The 2026-10-19 agents keep the GPU rules: the scheduled ones (llmredteam, weekrollup, alertwatch heartbeat) run
before 07:00; alertwatch is event-driven but **bounded** (coalesce + min-interval, and during 08:00-22:00 it
triages only `critical` alerts live, holding the rest for the top of the hour); agentdemo/patchrun are run by
hand. agentdemo and llmredteam each use **two** LiteLLM keys (two personas / probe+judge).

## Design rules

- **Local model only, one model only.** Every key is restricted to `qwen4-35b-a3b`. Calling other LM Studio
  models makes them load next to qwen4 and pushes it onto the CPU (~0.3 tok/s).
- **Run before the workday.** The GPU is used interactively 08:00-22:00, so all schedules finish before 07:00.
  A typical morning uses the GPU for ~8 minutes in total (secnews ~1.5 min, labwatch ~1.5 min, cvewatch ~1.5 min,
  patchwatch ~3.5 min).
- **One LiteLLM key and one agent-registry entry per agent**, so spend and traffic are attributed per agent
  on the LiteLLM *Agents* page. Keys allow 1 request in flight and 30 rpm.
- **Guardrails are default-on; keys opt out.** Since 2026-12-22 the gateway has four default-on guardrails
  (`lab-indirect-injection`, `lab-secret-redaction`, `agentdemo-tool-policy`, `redteam-target-filter`; they replaced
  the old `basic-safety-filter`). Per-key guardrail *attachment* is LiteLLM Enterprise-only, so each key instead lists
  what it skips in `metadata.opted_out_global_guardrails` (admin-set; a caller can't change it). Most agents keep
  injection + secret redaction. See [litellm/README.md](litellm/README.md).
- **No secrets in this repo.** Keys and the Gmail app password live only in root-only env files on .98
  (`/opt/secnews/secnews.env`, `/opt/labagents/labagents.env`, `/opt/inboxwatch/inboxwatch.env`). The
  `*.env.example` files are templates. LiteLLM keys are generated by `litellm/register_agent.py` straight into a
  mode-600 file and never printed.

## Layout on .98

| Path | Contents |
|---|---|
| `/opt/secnews/` | `app/` (secnews.py, Containerfile), `secnews.env` (600), `data/reports/` |
| `/opt/labagents/` | `app/labagents/` (common + agent modules), `app/labinventory.py`, `app/Containerfile`, `hosts.conf`, `labagents.env` (600), `data/inventory/`, `data/reports/<agent>/` |
| `/opt/inboxwatch/` | `app/` (inboxwatch.py, mailbox.py, Containerfile), `inboxwatch.env` (600), `data/reports/inboxwatch-agent/{triage,drill}/` |
| `/usr/local/bin/` | `secnews`, `labwatch`, `cvewatch`, `patchwatch`, `labinventory`, `servicemap`, `alertwatch`, `patchrun`, `weekrollup`, `agentdemo`, `llmredteam`, `opsagent`, `inboxwatch` |
| `/etc/systemd/system/` | `<name>.service` + `<name>.timer` for the scheduled agents; plus `alertwatch.service` (always-on receiver) and `alertwatch-heartbeat.service` (the heartbeat the timer runs) |

Reports: `/opt/secnews/data/reports/latest.html` and `/opt/labagents/data/reports/<agent>/latest.html`.
Browse them all at **http://192.168.1.98:9440/reports/** (LAN only; served by `servicemap-web`, linked from Grafana and
from the footer of the cropseyit.com page on rasp5). In Grafana: *Agent Lab · Daily Reports* and *Lab Service Map*.

## Reproduce the lab

The lab is built so it can be rebuilt from this repo on new hardware or in a cloud account (for example one EC2
instance). The **minimum** is two things: **an LLM endpoint** (OpenAI-compatible, ideally behind an AI gateway such as
LiteLLM so every agent gets its own key) and **an email account** (IMAP/SMTP with an app password). What else
you need depends on which agents you run:

| Tier | Agents | Needs |
|---|---|---|
| 1. Standalone | **inboxwatch** | LLM + email. Nothing else. `inboxwatch-agent/install.sh` does the whole install on any systemd Linux host with podman or docker. |
| 2. Internet-only | **secnews**, **llmredteam** | LLM + email + outbound internet (RSS, NVD, KEV) |
| 3. Lab-aware | labwatch, alertwatch, cvewatch, patchwatch, patchrun, servicemap, labinventory, weekrollup, ops-agent | A host to run on with passwordless SSH + `sudo -n` to the hosts it manages (`labinventory/hosts.conf`), Prometheus/Loki/Alertmanager for labwatch/alertwatch, and edits to `LAB_HOSTS` in `lab-agents-common/labagents/common.py` for your network |
| 4. Demo target | **agentdemo** | A crAPI instance and its MCP server (`AGENTDEMO_MCP_URL`) |

**Order:** (1) the LLM and LiteLLM gateway, with the guardrails from [litellm/README.md](litellm/README.md) and
`store_prompts_in_spend_logs: true` if an agent-security platform will scan prompts; (2) one key per agent with
`litellm/register_agent.py`; (3) the agents, by tier, using the steps below; (4) optionally connect your
agent-security platform to the gateway and work through [LAB-GUIDE.md](LAB-GUIDE.md).

**On AWS:** put LiteLLM on the instance and set its model list to Bedrock (`model: bedrock/<model-id>`, auth from the
instance role); the agents don't change, only `LITELLM_URL`/`LLM_BASE_URL` and `MODEL`/`LLM_MODEL` do. Run the
containers with podman or docker; the systemd units in each folder work as-is. Keep the gateway the *only* path to
the model (security groups), or scenario 8 of the lab guide applies to you.

## Install everything from scratch

Prerequisites on .98: Rocky 9, rootful podman, `sudo`, passwordless SSH from `mcropsey` to every lab host
with `sudo -n` there (labinventory and servicemap need that). For servicemap's GitHub publishing: a clone of
`cropsey-lab` at `~/cropsey-lab` that can push (HTTPS token in `~/.git-credentials`). On .100: LiteLLM in the `litellm` podman container.
A Gmail app password (https://myaccount.google.com/apppasswords, needs 2-Step Verification).

1. **LiteLLM keys** (on .100): see [litellm/README.md](litellm/README.md). One key per agent.
2. **secnews**: see [secnews-agent/README.md](secnews-agent/README.md).
3. **Shared lab-agents image + env**: see [lab-agents-common/README.md](lab-agents-common/README.md).
4. **labinventory**, then **labwatch**, **cvewatch**, **patchwatch**: see each folder's README.
5. **servicemap-agent** (map page on :9440, reports listing, Grafana dashboard, Prometheus job, GitHub publishing):
   see [servicemap-agent/README.md](servicemap-agent/README.md).
6. **agenthub** (reports into Prometheus + Loki, *Agent Lab · Daily Reports* dashboard): see [agenthub/README.md](agenthub/README.md).

Quick version, run from a checkout of this repo on .98:

```bash
# shared image
sudo mkdir -p /opt/labagents/app/labagents /opt/labagents/data && sudo chown mcropsey: /opt/labagents/data
sudo cp lab-agents-common/labagents/*.py labwatch-agent/labwatch.py cvewatch-agent/cvewatch.py \
        patchwatch-agent/patchwatch.py servicemap-agent/servicemap.py /opt/labagents/app/labagents/
sudo cp lab-agents-common/Containerfile /opt/labagents/app/
sudo install -m 600 lab-agents-common/labagents.env.example /opt/labagents/labagents.env   # fill in keys + SMTP_PASS
sudo podman build -t localhost/labagents:latest -f /opt/labagents/app/Containerfile /opt/labagents/app

# inventory collector (runs on the host as mcropsey)
sudo install -m 755 labinventory/labinventory.py /opt/labagents/app/labinventory.py
sudo install -m 644 labinventory/hosts.conf /opt/labagents/hosts.conf

# wrappers + timers
for a in labinventory/labinventory labwatch-agent/labwatch cvewatch-agent/cvewatch patchwatch-agent/patchwatch; do
  sudo install -m 755 $a /usr/local/bin/; done
sudo cp labinventory/*.service labinventory/*.timer labwatch-agent/*.service labwatch-agent/*.timer \
        cvewatch-agent/*.service cvewatch-agent/*.timer patchwatch-agent/*.service patchwatch-agent/*.timer \
        /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now labinventory.timer labwatch.timer cvewatch.timer patchwatch.timer

labinventory && labwatch --no-email && cvewatch --no-email && patchwatch --no-email   # smoke test

# servicemap: collector, publisher, web server (:9440), wrapper, units
sudo install -m 755 servicemap-agent/servicemap_collect.py servicemap-agent/servicemap_publish.sh \
        servicemap-agent/servicemap_web.py servicemap-agent/servicemap_mcp.py /opt/labagents/app/
# MCP client (any machine with the lab SSH key): no port, the client starts it over SSH
#   claude mcp add --scope user servicemap -- ssh -o BatchMode=yes 192.168.1.98 python3 /opt/labagents/app/servicemap_mcp.py
# public entry points for the security view: edit /opt/labagents/data/servicemap/exposure.conf (template written on first run)
sudo install -m 755 servicemap-agent/servicemap /usr/local/bin/
sudo cp servicemap-agent/servicemap.service servicemap-agent/servicemap.timer servicemap-agent/servicemap-web.service \
        /etc/systemd/system/
# open :9440 WITHOUT firewall-cmd --reload (a reload on .98/.101/.102 can break container networking)
sudo firewall-cmd --add-port=9440/tcp && sudo firewall-cmd --permanent --add-port=9440/tcp

# agenthub: report exporter on :9430
sudo mkdir -p /opt/agenthub && sudo install -m 755 agenthub/agenthub.py /opt/agenthub/
sudo cp agenthub/agenthub.service /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now servicemap-web.service agenthub.service servicemap.timer
servicemap                                                                             # first map + publish

# agents added 2026-10-19 (alertwatch, patchrun, weekrollup, agentdemo, llmredteam)
sudo cp lab-agents-common/labagents/{mcpclient,alertwatch,weekrollup,patchrun,agentdemo,llmredteam}.py \
        /opt/labagents/app/labagents/                                                  # + rebuild image (podman build line above)
sudo mkdir -p /opt/labagents/data/reports/{alertwatch,weekrollup,patchrun,agentdemo,llmredteam}
for a in alertwatch-agent/alertwatch weekrollup-agent/weekrollup patchrun-agent/patchrun \
         agentdemo-agent/agentdemo llmredteam-agent/llmredteam; do sudo install -m 755 $a /usr/local/bin/; done
sudo cp alertwatch-agent/*.service alertwatch-agent/*.timer weekrollup-agent/*.service weekrollup-agent/*.timer \
        llmredteam-agent/*.service llmredteam-agent/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now alertwatch.service alertwatch.timer weekrollup.timer llmredteam.timer
# Alertmanager -> alertwatch: set the webhook receiver in /opt/monitoring/alertmanager/config/alertmanager.yml
#   (route.receiver: alertwatch, webhook url http://192.168.1.98:9435/alert) and restart alertmanager.
# LiteLLM keys for all seven new aliases: see litellm/README.md. Grafana dashboard: agenthub/grafana/agents-ii.json.

# Grafana + Prometheus on .98 (see servicemap-agent/README.md and agenthub/README.md):
#   dashboards -> /opt/monitoring/grafana/dashboards/{Lab Service Map,Agent Lab}/
#   Prometheus jobs `agenthub` (localhost:9430) and `servicemap` (localhost:9440) in prometheus/config/prometheus.yml

# inboxwatch (standalone: own image, own env; 2026-12-25). Key: litellm/register_agent.py < inboxwatch-agent/litellm-agent.json
cd inboxwatch-agent && ./install.sh     # 1st run creates /opt/inboxwatch/inboxwatch.env; fill LLM_API_KEY + MAIL_*, run again
inboxwatch --no-email && inboxwatch drill --only direct-override --no-email
```

Not in this repo, kept with the monitoring stack on .98: the Prometheus config and the rest of the Grafana dashboards
(`/opt/monitoring`, generator `gen_dashboards.py`; see `cropsey-lab/lab-inventory.md`).

## Operating

```bash
systemctl list-timers 'secnews*' 'lab*' 'cvewatch*' 'patchwatch*' 'inboxwatch*'   # next runs
journalctl -u labwatch --since today                                 # logs of a scheduled run
labwatch --help                                                      # every agent takes --no-email / --to
```

To change code: edit the file under `/opt/labagents/app/labagents/` (or `/opt/secnews/app/`), then rebuild
that image with the `podman build` line above. Env-file edits apply on the next run without a rebuild.

## Troubleshooting (all agents)

| Symptom | Cause / fix |
|---|---|
| `Content blocked: <category> ... '<keyword>'` (HTTP 400) | A default-on guardrail matched (most often a `lab-indirect-injection` keyword in tool or feed text). Opt that key out of that guardrail in its `opted_out_global_guardrails`, or narrow the guardrail's keyword pair (see litellm/). For inboxwatch drills a block is the expected result. |
| `model gave no JSON answer` / `finish_reason=length` | qwen4's reasoning used up `max_tokens` (24000). Shrink the prompt or raise the limit in `common.py`. |
| Very slow LLM calls | Another model is loaded in LM Studio next to qwen4; unload it. |
| Email `535` auth error | Gmail app password revoked or Google password changed; make a new app password, update both env files. |
| `401`/`403` from LiteLLM | Key deleted or its model list changed; re-run `litellm/register_agent.py` for that agent. |
| No email at all | `journalctl -u <agent> --since today`. A failed run sends nothing; cvewatch also stays quiet when nothing affects the lab. |
| alertwatch never triages a daytime alert | By design: 08:00-22:00 it triages only `critical` alerts live and holds the rest to the top of the hour. Check the receiver got it: `journalctl -u alertwatch`. |
| alertwatch didn't get the alert | Alertmanager receiver must be `alertwatch` with webhook `http://192.168.1.98:9435/alert`; restart alertmanager after editing (no lifecycle reload on v0.34.1). |
| agentdemo: `connect`/MCP error | The crapi-mcp server on `.102:8009` must be up and `AGENTDEMO_MCP_URL` correct; test with `curl -X POST .../mcp` initialize. |
| patchrun: "approval token does not match" | A newer patchwatch report changed the plan id. Run a dry-run (`patchrun`) to get the current token. |
| llmredteam shows everything `blocked` | Expected if the probe key is opted out of the guardrail — it must **not** be. Check `LLMREDTEAM_PROBE_KEY`'s metadata in LiteLLM. |
