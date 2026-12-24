# servicemap MCP server

`servicemap_mcp.py` lets an AI assistant (Claude Code, opencode, or any MCP client) ask questions about the lab
and get answers from servicemap-agent's real data instead of from memory or guesswork.

Added 2026-12-24. Code: [`servicemap_mcp.py`](servicemap_mcp.py) (about 190 lines, Python stdlib only).

## What it's for

servicemap-agent already builds a complete picture of the lab every morning at 05:40:
- what runs on every host
- what talks to what
- what can be reached from outside
- which SSH keys can log in where
- which known CVEs land on which components

Until now that picture existed only as a web page and two JSON files on .98. A person could read it, but an
assistant helping with the lab couldn't use it without dumping large files into its context.

The MCP server exposes that picture as a handful of read-only tools, so an assistant can answer questions like:

| Question | Tool |
|---|---|
| "What's running on .101?" / "Where does LiteLLM run?" | `lab_hosts`, `find_components` |
| "What breaks if I stop the LiteLLM container?" | `dependencies` (who calls it, what it calls) |
| "What can be reached from the internet right now?" | `exposure` |
| "If this host is compromised, where else can the attacker log in?" | `ssh_trust` |
| "Which known CVEs sit on reachable components?" | `vulnerable_exposed` |
| "What changed security-wise since yesterday?" | `security_changes` |

## Why it was created

It came out of a lab review on 2026-12-24 that kept running into the same gap:

1. **Answers came from stale notes, not current facts.** To answer "is my lab exposed to this CVE?" or "what can
   reach Jenkins?", the assistant had to SSH around, re-discover things the map already knew, or rely on notes
   that had drifted from reality (for example, a job that had moved to a different host). The map is
   regenerated daily from the hosts themselves, so it's the most current source there is.
2. **The new security view needed a question-and-answer interface.** The same day, servicemap gained exposure
   tiers, an SSH trust map and a CVE × exposure join. Those are most useful when you can ask "show me the path
   from the internet to X" without reading a whole page.
3. **More than one assistant needs it.** Claude Code on the Mac and opencode on the lab boxes both help run the
   lab. An MCP server is the one interface all of them speak, so they all get the same answers.
4. **The raw files are too big to paste around.** `servicemap.json` is about 370 KB. Each tool returns only the
   slice that answers the question.

It was suggestion #5 of a set of servicemap improvements. The others were exposure tiers, the SSH trust graph,
CVE badges, and treating hosts that Prometheus reports down as offline.

## Why it's built this way

| Decision | Reason |
|---|---|
| **stdio over SSH, no network port** | Lab hardening was the theme of the review that produced this. A new listening service would be one more thing to expose and secure. Over SSH it inherits SSH's authentication and encryption, opens nothing, and exists only while a client is connected. |
| **Runs on .98, not .102** | .102 hosts the *network* MCP servers that are demo/traffic targets for the API security sensor (crapi-mcp, vampi-mcp). This one isn't a demo target; it reads servicemap's output, which lives on .98. Running next to the data avoids copying it around. |
| **Read-only** | It answers questions; it never changes the lab. Every tool carries the MCP `readOnlyHint`. Actions (patching, restarts) stay with the agents built for them (patchrun, ops-agent) and their approval and audit paths. |
| **Reads the files fresh on every call** | Answers always reflect the latest servicemap run, with no cache to go stale and no state to manage. |
| **Stdlib only, single file** | Runs on the host's Python 3.9 with nothing to install or update. Same approach as the collectors. |
| **Results capped at 40 rows** | Keeps answers small enough for an assistant's context; tools say when results were truncated. |

## What it deliberately does not do

- **It doesn't expose secrets.** The map never contains command lines, environment variables or key material, and
  SSH keys appear only as fingerprints and file paths.
- **It isn't public.** The security data it serves (`security.json`) is LAN-only and never published to GitHub.
  This server can only be reached by someone who can already SSH into .98 with the lab key.
- **It doesn't run collections.** It serves the last daily snapshot. To refresh, run `servicemap` on .98.

## Using it

Register it once on any machine that has the lab SSH key:

```
claude mcp add --scope user servicemap -- ssh -o BatchMode=yes 192.168.1.98 python3 /opt/labagents/app/servicemap_mcp.py
```

opencode: add the same command as a local (stdio) MCP server in `~/.config/opencode/config.json`.

Install / update on .98 (part of the servicemap install steps in the [top-level README](../README.md)):

```
sudo install -m 755 servicemap-agent/servicemap_mcp.py /opt/labagents/app/
```

Quick test without a client: pipe JSON-RPC lines into it over SSH, e.g. an `initialize` request followed by
`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`.

## Tools

| Tool | Arguments | Returns |
|---|---|---|
| `lab_hosts` | — | every host: IP, name, role, OS, reachable or not, component count |
| `find_components` | `query`, `host`, `include_baseline` | matching services/containers/timers/cron/k8s workloads with ports, image, purpose and exposure tier |
| `dependencies` | `component` (id or words) | what it calls and what calls it, with ports and how the link was seen (observed / configured / declared) |
| `exposure` | `tier` (internet, published, lan, local) | components at that tier with the verified public paths; default: everything reachable from outside |
| `ssh_trust` | `host` | each key: where the private half is held, where it logs in, root via sudo, mesh/app-data flags |
| `vulnerable_exposed` | `all` | cvewatch findings joined to components and their exposure, worst first |
| `security_changes` | — | security-relevant changes since the previous map, and risky containers |

Data sources: `/opt/labagents/data/servicemap/site/servicemap.json` (the published map) and `security.json` (the
private security view), both written by servicemap-agent. The site directory can be overridden with
`SERVICEMAP_SITE`.
