#!/usr/bin/env python3
"""servicemap MCP server: lets Claude Code / opencode query the lab service map and security view.

Why it exists and how it's designed: see MCP.md next to this file. In short: servicemap-agent already
knows what runs where, what talks to what, what is reachable from outside and which keys log in where;
this gives assistants read-only access to those current facts instead of stale notes or 370 KB file dumps.

Speaks MCP (JSON-RPC 2.0) over stdio, so it opens no port: clients start it through SSH, e.g.
    claude mcp add --scope user servicemap -- ssh -o BatchMode=yes 192.168.1.98 python3 /opt/labagents/app/servicemap_mcp.py
Read-only. Reads the files servicemap-agent writes each morning (re-read on every call, so answers follow the
latest run): site/servicemap.json (the published map) and site/security.json (the private security view).
Stdlib only (runs on the host's python3.9).
"""
import json
import os
import sys
from pathlib import Path

SITE = Path(os.environ.get("SERVICEMAP_SITE", "/opt/labagents/data/servicemap/site"))
LIMIT = 40


def load(name: str) -> dict:
    try:
        return json.loads((SITE / name).read_text())
    except (OSError, ValueError) as e:
        raise RuntimeError(f"can't read {SITE / name}: {e}")


def _tiers() -> dict:
    try:
        return {x["id"]: x["tier"] for x in load("security.json").get("exposure", [])}
    except RuntimeError:
        return {}


def _match(c: dict, q: str) -> bool:
    hay = " ".join(str(c.get(k, "")) for k in ("id", "name", "purpose", "image", "detail", "category", "kind",
                                                "description", "group", "namespace")).lower()
    return all(w in hay for w in q.lower().split())


def lab_hosts(_args):
    m = load("servicemap.json")
    out = []
    for ip, h in sorted(m["hosts"].items(), key=lambda kv: tuple(int(x) for x in kv[0].split("."))):
        n = sum(1 for c in m["components"].values() if ip in c.get("hosts", []) and not c.get("baseline"))
        out.append({"ip": ip, "name": h["name"], "role": h.get("role", ""), "os": h.get("os", ""),
                    "reachable": not h.get("error"), "error": h.get("error", "")[:120], "components": n})
    return {"generated_at": m["generated_at"], "hosts": out}


def find_components(args):
    m, tiers = load("servicemap.json"), _tiers()
    q, host = args.get("query", ""), args.get("host", "")
    hits = []
    for c in m["components"].values():
        if c.get("baseline") and not args.get("include_baseline"):
            continue
        if host and host not in c.get("hosts", []) and host != m["hosts"].get(c.get("host", ""), {}).get("name"):
            continue
        if q and not _match(c, q):
            continue
        hits.append({"id": c["id"], "name": c["name"], "host": c.get("host", ""), "kind": c["kind"],
                     "category": c.get("category", ""), "state": c.get("state", ""), "purpose": c.get("purpose", ""),
                     "ports": c.get("ports", [])[:6], "image": c.get("image") or c.get("detail", ""),
                     "schedule": c.get("schedule", ""), "exposure": tiers.get(c["id"], "")})
    return {"total": len(hits), "components": hits[:LIMIT], "truncated": len(hits) > LIMIT}


def dependencies(args):
    m = load("servicemap.json")
    comps = m["components"]
    q = args.get("component", "")
    ids = [k for k in comps if k == q] or [k for k, c in comps.items() if _match(c, q) and not c.get("baseline")]
    if not ids:
        return {"error": f"no component matches {q!r}; try find_components"}
    name = lambda k: f"{comps[k]['name']} ({m['hosts'].get(comps[k].get('host', ''), {}).get('name', comps[k].get('detail', ''))})"
    out = []
    for k in ids[:5]:
        out.append({"component": name(k), "id": k,
                    "calls": [{"to": name(x["dst"]), "ports": x["ports"], "seen_as": x["how"]} for x in m["edges"] if x["src"] == k],
                    "called_by": [{"from": name(x["src"]), "ports": x["ports"], "seen_as": x["how"]} for x in m["edges"] if x["dst"] == k]})
    return {"matches": len(ids), "results": out}


def exposure(args):
    s = load("security.json")
    tier = args.get("tier", "")
    rows = [x for x in s["exposure"] if not tier or x["tier"] == tier]
    if not tier:
        rows = [x for x in rows if x["tier"] in ("internet", "published")]
    return {"generated_at": s["generated_at"], "public_ip": s.get("public_ip", ""), "counts": s["counts"],
            "components": [{"name": x["name"], "host": x["host"], "tier": x["tier"], "lan_ports": x["lan_ports"],
                            "paths": [f"{p['entry']} -> {p['state']} {p['status']}" for p in x["paths"]]}
                           for x in rows[:LIMIT]],
            "undeclared_open_ports": [p["port"] for p in s.get("undeclared_ports", [])]}


def ssh_trust(args):
    s = load("security.json")
    host = args.get("host", "")
    keys = [k for k in s["ssh_keys"] if not host or any(host in (t["ip"], t["host"]) for t in k["targets"] + k["holders"])]
    return {"keys": [{"key": k["comment"], "fingerprint": k["fp"],
                      "held_at": [f"{h['host']}:{h['path']}" for h in k["holders"]] or ["outside the lab"],
                      "logs_in_to": sorted({f"{t['host']} as {t['user']}" + (" (root via sudo)" if t["root"] else "")
                                            for t in k["targets"]}),
                      "mesh": k["mesh"], "key_in_app_data": [f"{h['host']}:{h['path']}" for h in k["app_data"]]}
                     for k in keys]}


def vulnerable_exposed(args):
    s = load("security.json")
    rows = s["vulns"] if args.get("all") else [v for v in s["vulns"] if v["tier"] in ("internet", "published", "lan")]
    return {"cvewatch_report": s.get("cvewatch_report", ""),
            "findings": [{k: v[k] for k in ("product", "host", "component", "tier", "verdict", "severity", "cves", "action")}
                         for v in rows[:LIMIT]]}


def security_changes(_args):
    s = load("security.json")
    return {"generated_at": s["generated_at"], "changes": s.get("changes", []),
            "risky_containers": [{k: c[k] for k in ("name", "host", "why", "severity")} for c in s["containers"]
                                 if not c["expected"]]}


TOOLS = {
    "lab_hosts": (lab_hosts, "List lab hosts with role, OS, reachability and component count.", {}),
    "find_components": (find_components, "Search running components (services, containers, timers, cron, k8s) by "
                        "words in name/purpose/image/category; optional host (IP or name). Includes exposure tier.",
                        {"query": {"type": "string"}, "host": {"type": "string"},
                         "include_baseline": {"type": "boolean"}}),
    "dependencies": (dependencies, "What a component calls and what calls it (observed sockets, configured endpoints).",
                     {"component": {"type": "string", "description": "component id or search words"}}),
    "exposure": (exposure, "Components reachable from outside (internet / published), or every component of a tier "
                 "(internet, published, lan, local), with the verified public paths.",
                 {"tier": {"type": "string", "enum": ["internet", "published", "lan", "local"]}}),
    "ssh_trust": (ssh_trust, "SSH keys: where each private key is held and where it logs in (root = passwordless sudo). "
                  "Optional host filter.", {"host": {"type": "string"}}),
    "vulnerable_exposed": (vulnerable_exposed, "cvewatch findings joined to components and their exposure, worst first.",
                           {"all": {"type": "boolean", "description": "include localhost-only and host packages"}}),
    "security_changes": (security_changes, "Security-relevant changes since the previous map, and risky containers.", {}),
}


def handle(msg: dict):
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        return {"protocolVersion": (msg.get("params") or {}).get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "servicemap", "version": "1.0"},
                "instructions": "Read-only view of the Cropsey lab: what runs where, dependencies, exposure, SSH trust "
                                "and known CVEs, from servicemap-agent's latest daily run."}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [{"name": n, "description": d, "annotations": {"readOnlyHint": True},
                           "inputSchema": {"type": "object", "properties": props}} for n, (_, d, props) in TOOLS.items()]}
    if method == "tools/call":
        p = msg.get("params") or {}
        fn = TOOLS.get(p.get("name"), (None,))[0]
        if not fn:
            raise ValueError(f"unknown tool {p.get('name')}")
        try:
            result = fn(p.get("arguments") or {})
            return {"content": [{"type": "text", "text": json.dumps(result, indent=1, default=str)}]}
        except Exception as e:
            return {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}], "isError": True}
    if mid is None:  # notifications (initialized, cancelled, ...)
        return None
    raise LookupError(method)


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        try:
            result = handle(msg)
            if msg.get("id") is None:
                continue
            reply = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
        except LookupError as e:
            reply = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32601, "message": f"method not found: {e}"}}
        except Exception as e:
            reply = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32603, "message": str(e)}}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
