# servicemap-agent: lab service map

Part of [mikes-agents](../README.md). Every morning at **05:40** it logs into every host Grafana monitors, inventories
everything that runs there, has the local model label each component, and publishes a map to Grafana and to
[cropsey-lab/service-map](https://github.com/mcropsey/cropsey-lab/tree/main/service-map).

```
05:40 servicemap.service (oneshot, three steps)
  1  servicemap_collect.py  (host, as mcropsey)  ──ssh + sudo -n──► every Prometheus up{job="node"} target
       systemd + user units, timers, cron, podman (rootless + root), docker, k3s/microk8s workloads,
       long-running scripts outside any service, TCP listeners + connections (tagged with their cgroup),
       lab endpoints in each service's Environment/env-file          ──► data/servicemap/raw/latest.json
  2  labagents.servicemap   (podman, own LiteLLM key) ──► LiteLLM .100:4000 ──► qwen4-35b-a3b on .194
       components + dependency edges, category/purpose labels (cached), host roles, diff vs yesterday
                                                                    ──► data/servicemap/site/*
  3  servicemap_publish.sh  (host, as mcropsey) ──git push──► cropsey-lab/service-map/ (only if the map changed)

servicemap-web.service  servicemap_web.py :9440 ──► data/servicemap/site/  (page, SVGs, /metrics)
                                              └─► /reports/: every agent's reports (read-only bind mounts)
```

## What it produces

| File (in `/opt/labagents/data/servicemap/site/`, served at `http://192.168.1.98:9440/`) | Use |
|---|---|
| `index.html` | Interactive map: stat tiles, changes since yesterday, fleet map (host cards with a chip per component), AI dependency diagram, all dependencies, Kubernetes workloads, per-host inventory. Filter box, category toggles, "show OS baseline". `?theme=dark` / `?theme=light` force a theme. |
| `fleet-{dark,light}.svg`, `ai-map-{dark,light}.svg` | Standalone images of the two diagrams (Grafana Text panels can show `<img>`; they strip iframes) |
| `metrics` | Prometheus exposition: `servicemap_component_info`, `servicemap_edge_info`, `servicemap_components`, `servicemap_hosts`, `servicemap_changes`, `servicemap_last_run_timestamp_seconds` |
| `README.md`, `servicemap.json` | GitHub view (mermaid diagram + tables) and the published model |

**`/reports/`** on the same server lists every agent's reports (labwatch, cvewatch, patchwatch, secnews, servicemap),
newest first with each run's status and headline, linking to `/reports/<agent>/<stamp>.html|json`. The report folders
are bind-mounted read-only into the sandboxed (`DynamicUser`) service, so `/opt/secnews` stays root-only.

Also: `data/servicemap/history/<stamp>.json` (one per run), `data/reports/servicemap/` (like the other agents), and an
email **only when something changed** (no email on the first run or on quiet days).

## Categories

`AI agents` · `AI platform` · `Observability` · `API security` · `Network & ingress` · `Ops & CI` · `Platform & data` ·
`Lab target apps`, plus an `ai` flag for anything that uses or serves an LLM. Colours are the 8-slot categorical palette,
checked for colour-blind separation in light and dark. Distro services (sshd, chronyd, NetworkManager, podman healthcheck
timers, run-parts cron, ...) are marked **baseline**: hidden by default, never sent to the model, ignored in diffs.

## Dependencies (edges)

* **observed**: established TCP connections at collection time; the client's cgroup names the service/container,
  the server port is matched to the component listening on it (container port maps, listener cgroups, k8s NodePorts).
* **configured**: `host:port` URLs in a service's `Environment=` or `--env-file` / `EnvironmentFile=` (e.g. the lab agents
  -> LiteLLM `.100:4000`, LiteLLM -> LM Studio `.194:1234`, mcp-heartbeat -> crapi-mcp `.102:8009`). Only `host:port` is kept.
* **declared**: optional `/opt/labagents/data/servicemap/extra-edges.conf`, lines like
  `192.168.1.100/podman-root/root/litellm -> 192.168.1.194:1234` (component id from `servicemap.json`).

## Secrets and what gets published

The collector never keeps full command lines for anything published: services keep the program + script path, cron
keeps the command after a redaction pass (`key=***`, `--password ***`, bearer tokens, `user:pass@`, long random strings),
processes keep the script path only, containers keep image/ports/labels (no env). The GitHub repo is public, so the map
holds about the same detail as `lab-inventory.md`: hosts, service names, images, ports and schedules.

## LLM use

One key and registry entry, alias **`servicemap-agent`** (`SERVICEMAP_KEY` in `/opt/labagents/labagents.env`),
registered with [`../litellm/register_agent.py`](../litellm/) (skills `component-classify`, `host-roles`; guardrail opt-out
like the other agents). Labels are cached in `data/servicemap/classify-cache.json` by component signature, so a normal
morning asks the model only about new or changed components (first run: ~110 components in ~2.5 min; typical: 0-10 in
seconds). If the model is unavailable the rule-based labels are used and the page says so. `--reclassify` re-asks everything.

## Install (on .98)

```bash
cd ~/mikes-agents/servicemap-agent
sudo install -m 644 servicemap.py /opt/labagents/app/labagents/servicemap.py
sudo install -m 755 servicemap_collect.py servicemap_publish.sh servicemap_web.py /opt/labagents/app/
sudo install -m 755 servicemap /usr/local/bin/
sudo install -m 644 servicemap.service servicemap.timer servicemap-web.service /etc/systemd/system/
(cd /opt/labagents/app && sudo podman build -t localhost/labagents:latest .)
# LiteLLM key: see ../litellm/README.md (alias servicemap-agent, env var SERVICEMAP_KEY)
sudo firewall-cmd --add-port=9440/tcp && sudo firewall-cmd --permanent --add-port=9440/tcp   # never --reload on .98
sudo systemctl daemon-reload && sudo systemctl enable --now servicemap-web.service servicemap.timer
servicemap            # first run: collect + label + publish
```

### Grafana

[`grafana/lab-service-map.json`](grafana/lab-service-map.json) is a provisioned dashboard ("Lab Service Map"): stat tiles,
the fleet map and AI map images (Text panels with `<img>`, which work with Grafana's default HTML sanitizer), a filterable
table of every component and a dependency table, plus a link to the interactive page. Installed 2026-10-13 at
`/opt/monitoring/grafana/dashboards/Lab Service Map/` (folder "Lab Service Map", `/d/lab-service-map`, datasource uid `prometheus`).

The stat and table panels read Prometheus job `servicemap` in `/opt/monitoring/prometheus/config/prometheus.yml`
(`honor_labels` keeps the map's own `host` label; `fallback_scrape_protocol` was needed while the page was served by
`python -m http.server`, which sent `application/octet-stream`; reload with `curl -X POST localhost:9090/-/reload`):

```yaml
  - job_name: servicemap
    scrape_interval: 5m
    honor_labels: true
    fallback_scrape_protocol: PrometheusText0.0.4
    static_configs:
      - targets: ["localhost:9440"]
```

## Operate

| Task | Command |
|---|---|
| Run everything now | `servicemap` |
| One step | `servicemap collect` · `servicemap agent [--no-llm] [--reclassify] [--no-email]` · `servicemap publish [--force]` |
| One host only (partial snapshot, not used by the agent) | `servicemap collect --only 192.168.1.101` |
| Logs | `journalctl -u servicemap.service` |
| Change which hosts are skipped | `SERVICEMAP_EXCLUDE` (default `192.168.1.77,192.168.1.78`: rk3/rk4 are reserved) |

`publish` refuses to run if `~/cropsey-lab/service-map/` has uncommitted edits, and commits only that folder.

## Tools (2026-12-22)

When labelling new components the model can inspect them on their host: `service_details`, `listening_ports`,
`list_services` (read-only, up to 4 rounds per batch). The container step mounts `~/.ssh` read-only for this.

## Security view (private, added 2026-12-24)

`security.html` + `security.json` in the site dir, served on `:9440` and **never in the publish list**
(`servicemap_publish.sh` FILES): they are an attacker's shortlist.

* **Exposure tier** per running component: `local` (127.0.0.1), `lan` (0.0.0.0), `published` (behind a closed
  tunnel hostname), `internet` (a request from outside got an answer). Router forwards and tunnel hostnames are
  declared in `/opt/labagents/data/servicemap/exposure.conf` (edit it when you change the router or tunnel); the
  collector then verifies each path through the public IP (router hairpin) and public DNS (Cloudflare DoH, because
  .98's /etc/hosts pins lab names to Kong), and tries `probe_ports` on the public IP for undeclared forwards.
  A forward to Kong expands into one check per Kong route Host header (`/opt/kong/kong.yml` on the Kong host).
* **SSH trust**: authorized-key fingerprints per account (+ passwordless sudo) and private keys found in homes,
  `/opt`, `/srv` and container volumes (fingerprints only; key material never leaves the host). Flags mesh keys
  (3+ hosts) and login keys inside app/container data.
* **Risky containers**: privileged, engine socket mounted, host `/` mounted, privileged + shared network.
* **CVEs x exposure**: the newest cvewatch findings joined to components and their tier. cvewatch reads
  `security.json` back and tells its judge which installs are `[exposure: internet]`.
* **Changes** (new internet paths, LAN listeners, SSH trust, risky containers, exposed CVEs, undeclared ports) are
  detected in code; the model only writes the why/action lines. Separate "Lab security: ..." email on any change.
* Metrics on `/metrics`: `servicemap_exposure_components{tier}`, `servicemap_internet_paths`, `servicemap_ssh_*`,
  `servicemap_risky_containers`, `servicemap_exposed_vulns`, `servicemap_security_changes`.

## MCP server

**Why it exists, what it's for and how it's built: [MCP.md](MCP.md).**

`servicemap_mcp.py` (stdlib, stdio, read-only, opens no port). Not a daemon: the MCP client starts it over SSH
for the length of a session. Tools: `lab_hosts`, `find_components`, `dependencies`, `exposure`, `ssh_trust`,
`vulnerable_exposed`, `security_changes`.

    claude mcp add --scope user servicemap -- ssh -o BatchMode=yes 192.168.1.98 python3 /opt/labagents/app/servicemap_mcp.py
