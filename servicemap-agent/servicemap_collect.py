#!/usr/bin/env python3
"""Lab service map collector (no LLM). Runs on .98 as mcropsey over the lab SSH key.

Visits every host Grafana shows (Prometheus `up{job="node"}` targets, minus EXCLUDE) and records what runs
there: systemd services (system + user), timers, cron jobs, podman (rootless + root), docker, Kubernetes
workloads (k3s / microk8s), long-running scripts outside any service, listening ports and established
connections to other lab hosts. Command lines are redacted here, before anything is written.

Writes DATA_DIR/servicemap/raw/<date>.json and raw/latest.json for servicemap-agent.

Usage: servicemap_collect.py [--only IP[,IP]] [--hosts-from prometheus|hostsconf]
Stdlib only (runs on the host's python3.9).
"""
import argparse
import datetime as dt
import json
import os
import re
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = Path(os.environ.get("LABAGENTS_HOME", "/opt/labagents"))
DATA = BASE / "data"
PROM = os.environ.get("PROM_URL", "http://192.168.1.98:9090")
# Shown in Grafana but reserved by the owner (see hosts.conf): never logged into.
EXCLUDE = set(os.environ.get("SERVICEMAP_EXCLUDE", "192.168.1.77,192.168.1.78").split(","))

# Runs on each host via `ssh host bash -s`. Every block prints an "@@@ <section>" marker first.
REMOTE = r'''
sec(){ echo "@@@ $1"; }
S="sudo -n"
sec os; . /etc/os-release; echo "$PRETTY_NAME"; uname -r; uptime -s; hostname -s; nproc
awk '/MemTotal/{print $2}' /proc/meminfo

# --- systemd (system) ---
timers=$($S systemctl list-units --type=timer --all --no-legend --plain --no-pager 2>/dev/null | awk '$2=="loaded"{print $1}')
sec timers
[ -n "$timers" ] && $S systemctl show --no-pager -p Id,Description,Unit,TimersCalendar,TimersMonotonic,LastTriggerUSec,NextElapseUSecRealtime,ActiveState,UnitFileState $timers
timer_units=$([ -n "$timers" ] && $S systemctl show --no-pager -p Unit --value $timers | sort -u)
svcs=$( ( $S systemctl list-units --type=service --state=running,failed,activating --no-legend --plain --no-pager | awk '{print $1}'; echo "$timer_units" ) | grep . | sort -u)
sec services
$S systemctl show --no-pager -p Id,Description,FragmentPath,User,ExecStart,ActiveState,SubState,UnitFileState,Type,ControlGroup,Result $svcs
# --- systemd (user managers: lingering users + anyone with a running user@ unit, uid >= 1000) ---
for u in $( (ls /var/lib/systemd/linger 2>/dev/null; loginctl list-users --no-legend 2>/dev/null | awk '{print $2}') | sort -u); do
  uid=$(id -u "$u" 2>/dev/null) || continue; [ "$uid" -ge 1000 ] || continue
  sec "userunits $u"
  $S systemctl --user -M "$u@" list-units --type=service,timer --state=running,failed,active --no-legend --plain --no-pager 2>/dev/null
done

# --- containers ---
if command -v podman >/dev/null 2>&1; then
  sec "podman root"; $S podman ps -a --format json 2>/dev/null
  for u in $( (id -un; ps -eo user=,comm= | awk '$2=="conmon"||$2=="podman"||$2=="catatonit"{print $1}'; ls /var/lib/systemd/linger 2>/dev/null) | sort -u); do
    [ "$u" = root ] && continue
    uid=$(id -u "$u" 2>/dev/null) || continue
    sec "podman user $u"
    if [ "$u" = "$(id -un)" ]; then podman ps -a --format json 2>/dev/null
    else $S -u "$u" env XDG_RUNTIME_DIR=/run/user/$uid podman ps -a --format json 2>/dev/null; fi
  done
fi
if command -v docker >/dev/null 2>&1 && ! docker --version 2>/dev/null | grep -qi podman; then
  sec docker; $S docker ps -a --no-trunc --format '{{json .}}' 2>/dev/null
fi

# --- kubernetes ---
for k in k3s microk8s; do
  command -v $k >/dev/null 2>&1 || continue
  K="$S $(command -v $k) kubectl"
  sec "k8s $k"
  $K get ns kube-system -o jsonpath='{.metadata.uid}' 2>/dev/null; echo
  $K get nodes,deploy,sts,ds,svc,cronjob,pods -A -o json 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin); out=[]
for i in d["items"]:
    m,s,st=i["metadata"],i.get("spec",{}),i.get("status",{})
    o={"kind":i["kind"],"ns":m.get("namespace",""),"name":m["name"],"labels":m.get("labels",{})}
    if i["kind"]=="Node":
        o["ip"]=next((a["address"] for a in st.get("addresses",[]) if a["type"]=="InternalIP"),"")
        o["version"]=st.get("nodeInfo",{}).get("kubeletVersion","")
    elif i["kind"]=="Pod":
        o.update(node=s.get("nodeName",""),phase=st.get("phase",""),
                 owner=[r["kind"]+"/"+r["name"] for r in m.get("ownerReferences",[])],
                 images=[c["image"] for c in s.get("containers",[])],
                 ready=sum(1 for c in st.get("containerStatuses",[]) if c.get("ready")),
                 restarts=sum(c.get("restartCount",0) for c in st.get("containerStatuses",[])))
    elif i["kind"]=="Service":
        o.update(type=s.get("type",""),ports=[str(p.get("nodePort") or p.get("port"))+"/"+p.get("protocol","TCP") for p in s.get("ports",[])])
    elif i["kind"]=="CronJob":
        o.update(schedule=s.get("schedule",""),images=[c["image"] for c in s["jobTemplate"]["spec"]["template"]["spec"]["containers"]])
    else:
        tpl=s.get("template",{}).get("spec",{})
        o.update(replicas=s.get("replicas",st.get("desiredNumberScheduled")),ready=st.get("readyReplicas",st.get("numberReady",0)),
                 images=[c["image"] for c in tpl.get("containers",[])])
    out.append(o)
print(json.dumps(out))'
done

# --- cron ---
sec cron
for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && $S awk -v f="$f" 'NF && $1 !~ /^#/ {print "system\t" f "\t" $0}' "$f"; done
for f in /var/spool/cron/* /var/spool/cron/crontabs/*; do [ -f "$f" ] && $S awk -v u="$(basename $f)" 'NF && $1 !~ /^#/ {print "user\t" u "\t" $0}' "$f"; done
for d in hourly daily weekly monthly; do for f in /etc/cron.$d/*; do [ -f "$f" ] && printf 'dir\t%s\t@%s %s\n' "$d" "$d" "$f"; done; done

# --- network (each socket tagged with the owning process's cgroup -> service/container) ---
cgof(){ [ -n "$1" ] && $S cat /proc/$1/cgroup 2>/dev/null | tail -1 | cut -d: -f3; }
sec listen
$S ss -tlnpH 2>/dev/null | while read -r line; do
  printf '%s\t%s\n' "$line" "$(cgof "$(grep -oE 'pid=[0-9]+' <<<"$line" | head -1 | cut -d= -f2)")"; done
sec conns
$S ss -tnpH state established 2>/dev/null | while read -r line; do
  printf '%s\t%s\n' "$line" "$(cgof "$(grep -oE 'pid=[0-9]+' <<<"$line" | head -1 | cut -d= -f2)")"; done
# lab endpoints each service is configured to call (host:port only, from Environment= and env files)
sec endpoints
for u in $svcs; do
  files=$( ($S systemctl show -p EnvironmentFiles --value "$u" | awk '{print $1}' | sed 's/^-//';
            $S systemctl show -p ExecStart --value "$u" | grep -oE -- '--env-file[= ][^ ;]+' | sed -E 's/--env-file[= ]//') | grep . )
  urls=$( ($S systemctl show -p Environment --value "$u"; for f in $files; do $S cat "$f" 2>/dev/null; done) |
          grep -oE 'https?://[A-Za-z0-9.-]+:[0-9]+' | sed -E 's#https?://##' | sort -u | tr '\n' ' ')
  [ -n "$urls" ] && echo "$u $urls"
done

# --- SSH trust (fingerprints only: key material never leaves the host) ---
# authorized keys per account, with whether that account can sudo without a password (= root on the host)
sec sshauth
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  $S test -f "$f" || continue
  u=$($S stat -c %U "$f")
  nopw=0; { [ "$u" = root ] || $S -l -U "$u" 2>/dev/null | grep -q NOPASSWD; } && nopw=1
  $S ssh-keygen -lf "$f" 2>/dev/null | while read -r bits fp rest; do printf '%s\t%s\t%s\t%s\n' "$u" "$nopw" "$fp" "$rest"; done
done
# private keys on disk: home dirs, app dirs and container volumes (a key inside an app's data is one RCE away)
sec privkeys
$S find /root /home /opt /srv /var/lib/docker/volumes /var/lib/containers/storage/volumes -maxdepth 7 -xdev -type f \
   -size -16k \( -name 'id_*' -o -name '*.key' -o -name '*.pem' -o -path '*/.ssh/*' -o -name '*_key' \) \
   ! -name '*.pub' ! -name 'known_hosts*' ! -name 'authorized_keys*' ! -name config 2>/dev/null |
while read -r f; do
  $S head -c 64 "$f" 2>/dev/null | grep -q 'PRIVATE KEY' || continue
  fp=$($S ssh-keygen -lf "$f" 2>/dev/null | awk '{print $2}')
  printf '%s\t%s\t%s\n' "$f" "${fp:--}" "$($S stat -c %U "$f")"
done

# --- container privileges: privileged flag, network mode, mount sources (paths only) ---
sec ctrsec
for rt in "sudo -n docker" "sudo -n podman" "podman"; do
  bin=${rt##* }
  command -v $bin >/dev/null 2>&1 || continue
  [ "$bin" = docker ] && docker --version 2>/dev/null | grep -qi podman && continue
  ids=$($rt ps -q 2>/dev/null); [ -n "$ids" ] || continue
  $rt inspect --format '{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Source}}>{{.Destination}};{{end}}' $ids 2>/dev/null |
    sed "s#^#$([ "$rt" = podman ] && echo podman-user || echo $bin)\t#"
done

# --- API gateway routes (Kong DB-less config): public hostname -> upstream URL, nothing else ---
sec kong
for f in /opt/kong/kong.yml; do
  $S test -f "$f" || continue
  $S python3 -c 'import sys, yaml
d = yaml.safe_load(open(sys.argv[1])) or {}
for s in d.get("services") or []:
    url = s.get("url") or "%s://%s:%s" % (s.get("protocol", "http"), s.get("host", ""), s.get("port", 80))
    for r in s.get("routes") or []:
        for h in r.get("hosts") or ["*"]:
            print("%s\t%s\t%s" % (h, s.get("name", ""), url))' "$f" 2>/dev/null
done

# --- long-running interpreters/scripts (attributed to their cgroup) ---
sec procs
$S ps -eo pid=,user=,etimes=,comm=,args= | awk '$3>300 && $4 ~ /^(python|node|java|bun|deno|ruby|perl|php|uvicorn|gunicorn|claude|opencode|ollama|bash|sh|npm|npx|uv|go|dotnet)/' |
while read -r pid user et comm args; do
  cg=$($S cat /proc/$pid/cgroup 2>/dev/null | tail -1 | cut -d: -f3); cwd=$($S readlink /proc/$pid/cwd 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$user" "$et" "$comm" "$cg" "$cwd" "${args:0:400}"
done
sec end
'''

# ---------- redaction: nothing secret leaves this function ----------
_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b([\w.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|auth|credential|private[_-]?key)[\w.-]*)(\s*[=:]\s*|\s+)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2***"),
    (re.compile(r"(?i)(--?(?:p|pw|pass|password|token|key|secret)(?:=|\s+))(\S+)"), r"\1***"),
    (re.compile(r"(?i)(bearer\s+)\S+"), r"\1***"),
    (re.compile(r"(\w+://)[^/\s:@]+:[^/\s@]+@"), r"\1***:***@"),
    (re.compile(r"\b(sk|pk|ghp|gho|ghs|github_pat|xox[abp]|glpat|AKIA)[-_A-Za-z0-9]{8,}"), "***"),
    (re.compile(r"\b[A-Za-z0-9+_\-]{32,}={0,2}(?![\w/])"), "***"),
]


def redact(text: str) -> str:
    for pat, rep in _SECRET_PATTERNS:
        text = pat.sub(rep, text)
    return text


# ---------- parsing ----------

def sections(out: str) -> dict:
    secs, cur = {}, None
    for line in out.splitlines():
        if line.startswith("@@@ "):
            cur = line[4:].strip()
            secs.setdefault(cur, [])
        elif cur:
            secs[cur].append(line.rstrip("\n"))
    return secs


def show_blocks(lines: list) -> list:
    """`systemctl show` output: blank-line separated KEY=VALUE blocks."""
    blocks, cur = [], {}
    for line in lines + [""]:
        if not line.strip():
            if cur:
                blocks.append(cur)
            cur = {}
        elif "=" in line:
            k, v = line.split("=", 1)
            cur[k] = v
    return blocks


def exec_of(execstart: str) -> tuple:
    """ExecStart={ path=/usr/bin/x ; argv[]=/usr/bin/x a b ; ... } -> (program, script-or-subcommand)."""
    m = re.search(r"argv\[\]=([^;]*)", execstart or "")
    argv = (m.group(1).split() if m else (execstart or "").split())
    if not argv:
        return "", ""
    prog = argv[0]
    rest = [a for a in argv[1:] if not a.startswith("-")]
    detail = ""
    if os.path.basename(prog).startswith(("python", "node", "bash", "sh", "perl", "ruby", "java", "bun", "deno")):
        detail = next((a for a in rest if "/" in a or a.endswith((".py", ".js", ".sh", ".jar"))), "")
    elif os.path.basename(prog) in ("podman", "docker") and rest:
        img = next((a for a in rest[1:] if ("/" in a or ":" in a) and not a.startswith("/")), "")
        detail = f"{rest[0]} {img}".strip()
    elif rest:
        detail = rest[0]
    return prog, redact(detail)[:160]


def parse_containers(engine: str, owner: str, lines: list) -> list:
    raw = "\n".join(lines).strip()
    if not raw:
        return []
    items = []
    if raw.startswith("["):
        try:
            items = json.loads(raw)
        except ValueError:
            return []
    else:  # docker: one JSON object per line
        for line in raw.splitlines():
            try:
                items.append(json.loads(line))
            except ValueError:
                pass
    out = []
    for c in items:
        if engine == "podman":
            labels = c.get("Labels") or {}
            if c.get("IsInfra"):
                continue
            # keep the bind address: "127.0.0.1:8080->80" and "0.0.0.0:8080->80" are very different exposures
            ports = sorted({f"{p.get('host_ip') or '0.0.0.0'}:{p.get('host_port')}->{p.get('container_port')}/"
                            f"{p.get('protocol', 'tcp')}" for p in (c.get("Ports") or []) if p.get("host_port")})
            out.append({"engine": "podman", "rootful": owner == "root", "owner": owner, "id": c.get("Id", "")[:12],
                        "name": (c.get("Names") or ["?"])[0], "image": c.get("Image", ""),
                        "state": c.get("State", ""), "status": c.get("Status", ""), "ports": ports,
                        "pod": c.get("PodName", ""),
                        "systemd_unit": labels.get("PODMAN_SYSTEMD_UNIT", ""),
                        "compose": labels.get("com.docker.compose.project", labels.get("io.podman.compose.project", "")),
                        "created": str(c.get("CreatedAt", ""))[:19]})
        else:
            labels = dict(kv.split("=", 1) for kv in (c.get("Labels") or "").split(",") if "=" in kv)
            ports = sorted({p.strip() for p in (c.get("Ports") or "").split(",") if "->" in p})
            out.append({"engine": "docker", "rootful": True, "owner": "root", "id": c.get("ID", "")[:12],
                        "name": c.get("Names", "?"),
                        "image": c.get("Image", ""), "state": c.get("State", ""), "status": c.get("Status", ""),
                        "ports": ports, "pod": "", "systemd_unit": "",
                        "compose": labels.get("com.docker.compose.project", ""),
                        "created": str(c.get("CreatedAt", ""))[:19]})
    return out


def parse(ip: str, name: str, out: str) -> dict:
    s = sections(out)
    o = s.get("os", []) + [""] * 6
    host = {"ip": ip, "name": name, "os": o[0], "kernel": o[1], "booted": o[2], "hostname": o[3],
            "cpus": int(o[4]) if o[4].isdigit() else None,
            "mem_gb": round(int(o[5]) / 1048576, 1) if o[5].isdigit() else None,
            "services": [], "timers": [], "user_units": [], "containers": [], "k8s": [], "cron": [],
            "listen": [], "conns": [], "endpoints": {}, "procs": [],
            "ssh_auth": [], "priv_keys": [], "ctr_security": [], "kong_routes": []}

    for line in s.get("sshauth", []):
        p = line.split("\t", 3)
        if len(p) >= 3 and p[2].startswith("SHA256:"):
            host["ssh_auth"].append({"user": p[0], "nopasswd_sudo": p[1] == "1", "fp": p[2],
                                     "comment": redact(p[3] if len(p) > 3 else "")[:80]})
    for line in s.get("privkeys", []):
        p = line.split("\t")
        if len(p) >= 2:
            host["priv_keys"].append({"path": p[0], "fp": p[1] if p[1].startswith("SHA256:") else "",
                                      "owner": p[2] if len(p) > 2 else ""})
    for line in s.get("ctrsec", []):
        eng, _, rest = line.partition("\t")
        p = rest.split("|", 3)
        if len(p) == 4:
            host["ctr_security"].append({"engine": eng, "name": p[0].lstrip("/"), "privileged": p[1] == "true",
                                         "network": p[2], "mounts": [m for m in p[3].split(";") if m][:30]})
    for line in s.get("kong", []):
        p = line.split("\t")
        if len(p) == 3:
            host["kong_routes"].append({"host": p[0], "service": p[1], "upstream": p[2]})

    for b in show_blocks(s.get("timers", [])):
        cal = re.findall(r"OnCalendar=([^;]+?)\s*;", b.get("TimersCalendar", ""))
        mono = re.findall(r"\{ (\w+) ; next_elapse", b.get("TimersMonotonic", ""))
        host["timers"].append({"unit": b.get("Id", ""), "activates": b.get("Unit", ""),
                               "description": b.get("Description", ""),
                               "schedule": ", ".join(cal) or ", ".join(mono),
                               "last": b.get("LastTriggerUSec", ""), "next": b.get("NextElapseUSecRealtime", ""),
                               "enabled": b.get("UnitFileState", ""), "active": b.get("ActiveState", "")})

    for b in show_blocks(s.get("services", [])):
        if not b.get("Id"):
            continue
        prog, detail = exec_of(b.get("ExecStart", ""))
        path = b.get("FragmentPath", "")
        origin = ("local" if path.startswith(("/etc/systemd/system", "/etc/systemd/user", "/run/systemd/generator"))
                  and not os.path.islink(path) else "vendor") if path else "transient"
        host["services"].append({"unit": b["Id"], "description": b.get("Description", ""), "path": path,
                                 "origin": origin, "user": b.get("User", "") or "root", "exec": prog,
                                 "detail": detail, "type": b.get("Type", ""), "state": b.get("ActiveState", ""),
                                 "sub": b.get("SubState", ""), "enabled": b.get("UnitFileState", ""),
                                 "result": b.get("Result", ""), "cgroup": b.get("ControlGroup", "")})

    for sec_name, lines in s.items():
        if sec_name.startswith("userunits "):
            user = sec_name.split(" ", 1)[1]
            for line in lines:
                parts = line.split(None, 4)
                if len(parts) >= 4 and parts[1] == "loaded":
                    host["user_units"].append({"user": user, "unit": parts[0], "state": parts[2], "sub": parts[3],
                                               "description": parts[4] if len(parts) > 4 else ""})
        elif sec_name == "podman root":
            host["containers"] += parse_containers("podman", "root", lines)
        elif sec_name.startswith("podman user "):
            host["containers"] += parse_containers("podman", sec_name.split()[-1], lines)
        elif sec_name == "docker":
            host["containers"] += parse_containers("docker", "root", lines)
        elif sec_name.startswith("k8s "):
            flavor = sec_name.split()[1]
            if len(lines) >= 2 and lines[1].startswith("["):
                host["k8s"].append({"flavor": flavor, "cluster_id": lines[0].strip(), "objects": json.loads(lines[1])})

    for line in s.get("cron", []):
        kind, src, entry = (line.split("\t", 2) + ["", ""])[:3]
        if re.match(r"^\s*[A-Z_]+=", entry):  # env assignment, e.g. MAILTO=
            continue
        parts = entry.split()
        if entry.startswith("@"):
            sched, rest = parts[0], parts[1:]
        else:
            sched, rest = " ".join(parts[:5]), parts[5:]
        run_as = ""
        if kind == "system" and rest:
            run_as, rest = rest[0], rest[1:]
        elif kind == "user":
            run_as = src
        host["cron"].append({"source": kind if kind != "system" else src, "schedule": sched,
                             "user": run_as, "command": redact(" ".join(rest))[:200]})

    for line in s.get("listen", []):
        sock, _, cg = line.partition("\t")
        p = sock.split()
        if len(p) < 4:
            continue
        addr, _, port = p[3].rpartition(":")
        host["listen"].append({"addr": addr.strip("[]"), "port": int(port) if port.isdigit() else port,
                               "process": ",".join(sorted(set(re.findall(r'"([^"]+)"', sock)))), "cgroup": cg})

    seen = set()
    for line in s.get("conns", []):
        sock, _, cg = line.partition("\t")
        p = sock.split()
        if len(p) < 4:
            continue
        lport = p[2].rpartition(":")[2]
        rip, _, rport = p[3].rpartition(":")
        rip = rip.strip("[]").replace("::ffff:", "")
        proc = (re.findall(r'"([^"]+)"', sock) or ["?"])[0]
        key = (lport, rip, rport, proc, cg)
        if rip.startswith("127.") or rip == "::1" or key in seen:
            continue
        seen.add(key)
        host["conns"].append({"local_port": int(lport) if lport.isdigit() else lport, "peer": rip,
                              "peer_port": int(rport) if rport.isdigit() else rport, "process": proc, "cgroup": cg})

    host["endpoints"] = {}
    for line in s.get("endpoints", []):
        parts = line.split()
        if len(parts) >= 2:
            host["endpoints"][parts[0]] = parts[1:]

    for line in s.get("procs", []):
        p = line.split("\t", 6)
        if len(p) < 7:
            continue
        pid, user, etimes, comm, cg, cwd, args = p
        argv = args.split()
        if "<defunct>" in args:
            continue
        if comm in ("bash", "sh") and not any(a.endswith(".sh") or ("/" in a and not a.startswith("-"))
                                              for a in argv[1:]):
            continue  # interactive shell, not a script
        if "-c" in argv[1:3]:
            script = "(inline " + comm + " -c)"
        else:
            script = next((a for a in argv[1:] if not a.startswith("-") and ("/" in a or "." in a)), "")
        if script and not script.startswith(("/", "(")) and cwd not in ("", "/"):
            script = cwd.rstrip("/") + "/" + script
        script = re.sub(r"^/home/[^/]+/", "~/", script)
        host["procs"].append({"pid": int(pid), "user": user, "age_h": round(int(etimes) / 3600, 1), "comm": comm,
                              "cgroup": cg, "script": redact(script)[:160], "args": redact(args)[:300]})
    return host


# ---------- public exposure probe (runs here on .98, not on the hosts) ----------
# The router and the Cloudflare tunnel can't be read over SSH, so their config is declared in exposure.conf and
# then verified: every declared path is requested for real through the public IP (router hairpin) or the
# tunnel hostname, and a short port list on the public IP catches forwards nobody declared.
EXPOSURE_CONF = DATA / "servicemap" / "exposure.conf"
EXPOSURE_TEMPLATE = """\
# Public entry points into the lab, for servicemap's exposure check (security.html; never published).
# public_ip auto            -> asks https://www.cloudflare.com/cdn-cgi/trace; or give the address
# forward <port> -> <lan ip>:<port>     router port forwards
# tunnel <hostname> -> <lan ip>:<port>  Cloudflare tunnel public hostnames (closed ones are reported as closed)
# probe_ports <ports...>    also try these on the public IP to catch undeclared forwards
public_ip auto
probe_ports 22 80 443 3000 4000 5000 5013 8000 8080 8443 8888 9090 9440
"""


def read_exposure_conf() -> dict:
    if not EXPOSURE_CONF.exists():
        EXPOSURE_CONF.parent.mkdir(parents=True, exist_ok=True)
        EXPOSURE_CONF.write_text(EXPOSURE_TEMPLATE)
    conf = {"public_ip": "auto", "forwards": [], "tunnels": [], "probe_ports": []}
    for line in EXPOSURE_CONF.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"(forward|tunnel)\s+(\S+)\s*->\s*([\d.]+):(\d+)$", line)
        if m:
            key = "forwards" if m.group(1) == "forward" else "tunnels"
            conf[key].append({"from": m.group(2), "ip": m.group(3), "port": int(m.group(4))})
        elif line.startswith("public_ip "):
            conf["public_ip"] = line.split()[1]
        elif line.startswith("probe_ports "):
            conf["probe_ports"] = [int(p) for p in line.split()[1:] if p.isdigit()]
    return conf


def public_dns(name: str) -> str:
    """A record from public DNS (Cloudflare DoH). .98's /etc/hosts pins lab hostnames to Kong on the LAN,
    so the system resolver would test the LAN path instead of what the internet sees. '' = no record."""
    req = urllib.request.Request(f"https://1.1.1.1/dns-query?name={urllib.request.quote(name)}&type=A",
                                 headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=8) as r:
        ans = json.loads(r.read()).get("Answer") or []
    return next((a["data"] for a in ans if a.get("type") == 1), "")


def http_probe(host: str, port: int, https: bool = False, host_header: str = "", timeout: float = 6,
               connect_ip: str = "") -> dict:
    """One GET / ; returns status, a few headers and the start of the body. Never follows redirects.
    connect_ip: dial this address but keep `host` for TLS SNI and the Host header."""
    import http.client
    import socket
    import ssl

    class _Pinned(http.client.HTTPSConnection):
        def connect(self):
            sock = socket.create_connection((connect_ip, self.port), self.timeout)
            self.sock = self._context.wrap_socket(sock, server_hostname=host)

    try:
        ctx = ssl.create_default_context()
        if https:
            conn = (_Pinned if connect_ip else http.client.HTTPSConnection)(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", "/", headers={"Host": host_header or host, "User-Agent": "servicemap-exposure-probe"})
        r = conn.getresponse()
        body = r.read(400).decode("utf-8", "replace")
        hdr = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        return {"status": r.status, "server": hdr.get("server", "")[:40], "ctype": hdr.get("content-type", "")[:40],
                "app": ",".join(k for k in hdr if k.startswith(("x-kong", "x-jenkins", "x-powered-by")))[:60],
                "body": body[:120]}
    except socket.gaierror:
        return {"status": None, "error": "no DNS"}
    except (OSError, http.client.HTTPException) as ex:
        return {"status": None, "error": f"{type(ex).__name__}: {ex}"[:80]}


def classify_probe(r: dict, via_kong: bool = False, tunnel: bool = False) -> str:
    """reachable | closed | no-route | no-dns | unreachable"""
    if r.get("error") == "no DNS":
        return "no-dns"
    if r.get("status") is None:
        return "unreachable"
    if via_kong and r["status"] == 404 and "no Route matched" in r.get("body", ""):
        return "no-route"
    if tunnel and r["status"] == 404 and r.get("server") == "cloudflare" and not r.get("ctype") and not r.get("body"):
        return "closed"  # hostname removed from the tunnel: Cloudflare answers itself with an empty 404
    return "reachable"


def probe_exposure(hosts: dict) -> dict:
    conf = read_exposure_conf()
    pub = conf["public_ip"]
    if pub == "auto":
        try:
            with urllib.request.urlopen("https://www.cloudflare.com/cdn-cgi/trace", timeout=10) as r:
                pub = next((l.split("=", 1)[1] for l in r.read().decode().splitlines() if l.startswith("ip=")), "")
        except OSError as ex:
            print(f"exposure: public IP lookup failed ({ex})", flush=True)
            pub = ""
    kong_routes = [dict(r, kong_ip=ip) for ip, h in hosts.items() for r in h.get("kong_routes", [])]
    # host ports Kong's proxy is published on, per host (container port 8000/8443 by Kong's defaults)
    kong_ports = {(ip, int(m.group(1))) for ip, h in hosts.items() for c in h.get("containers", [])
                  if "kong" in c.get("image", "").lower() and c.get("state") == "running" for pm in c.get("ports", [])
                  for m in [re.match(r"(?:.*:)?(\d+)->(8000|8443)/", pm)] if m}
    out = {"public_ip": pub, "conf": conf, "checks": [], "open_ports": []}

    def check(kind, label, target, result, state, **extra):
        out["checks"].append({"kind": kind, "entry": label, "target": target, "state": state, "result": result, **extra})

    for f in conf["forwards"]:
        tgt = f"{f['ip']}:{f['port']}"
        if not pub:
            check("forward", f"public :{f['from']}", tgt, {}, "unverified")
            continue
        r = http_probe(pub, int(f["from"]))
        check("forward", f"public :{f['from']}", tgt, r, classify_probe(r))
        if (f["ip"], f["port"]) in kong_ports:  # gateway behind the forward: every route is one Host header away
            for kr in kong_routes:
                if kr["kong_ip"] != f["ip"]:
                    continue
                r = http_probe(pub, int(f["from"]), host_header=kr["host"])
                check("forward-kong", f"public :{f['from']} Host: {kr['host']}", kr["upstream"], r,
                      classify_probe(r, via_kong=True), service=kr["service"])
    for t in conf["tunnels"]:
        tgt = f"{t['ip']}:{t['port']}"
        try:
            ip = public_dns(t["from"])
            r = http_probe(t["from"], 443, https=True, connect_ip=ip) if ip else {"status": None, "error": "no DNS"}
        except OSError as ex:
            ip, r = "", {"status": None, "error": f"DNS lookup failed: {ex}"[:80]}
        state = classify_probe(r, tunnel=True)
        if ip and ip == pub:
            # DNS-only record straight at the home IP: not the tunnel at all, so the router forwards decide.
            # Try plain HTTP through each declared forward with this hostname (that's what a browser would do).
            for f in conf["forwards"]:
                r2 = http_probe(pub, int(f["from"]), host_header=t["from"])
                if classify_probe(r2, via_kong=True) == "reachable":
                    r, state = dict(r2, via=f"http://{t['from']}:{f['from']}"), "reachable"
                    break
            r["note"] = "public DNS points straight at the home IP (not proxied by Cloudflare)"
        if (t["ip"], t["port"]) in kong_ports:
            kr = next((k for k in kong_routes if k["host"] == t["from"] and k["kong_ip"] == t["ip"]), None)
            check("tunnel-kong", t["from"], kr["upstream"] if kr else tgt, r, state,
                  service=kr["service"] if kr else "(no Kong route for this hostname)")
        else:
            check("tunnel", t["from"], tgt, r, state)
    declared = {int(f["from"]) for f in conf["forwards"] if str(f["from"]).isdigit()}
    if pub:
        import socket
        for port in conf["probe_ports"]:
            try:
                with socket.create_connection((pub, port), timeout=3):
                    pass
            except OSError:
                continue
            r = http_probe(pub, port, timeout=4)
            out["open_ports"].append({"port": port, "declared": port in declared, "result": r})
    reach = sum(1 for c in out["checks"] if c["state"] == "reachable")
    print(f"exposure: public IP {pub or '?'}, {len(out['checks'])} declared paths checked, {reach} reachable, "
          f"open on public IP: {', '.join(str(p['port']) for p in out['open_ports']) or 'none'}", flush=True)
    return out


# ---------- host list ----------

def hostsconf_names() -> dict:
    names = {}
    path = BASE / "hosts.conf"
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                ip, name = line.split()[:2]
                names[ip] = name
    return names


def grafana_hosts() -> list:
    """Hosts as Grafana sees them: every Prometheus node_exporter target."""
    url = PROM + "/api/v1/query?query=" + urllib.request.quote('up{job="node"}')
    with urllib.request.urlopen(url, timeout=20) as r:
        res = json.loads(r.read())["data"]["result"]
    return sorted({m["metric"]["instance"].rsplit(":", 1)[0] for m in res},
                  key=lambda ip: tuple(int(x) for x in ip.split(".")))


def ssh(ip: str) -> str:
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=30", ip, "bash -s"],
        input=REMOTE, capture_output=True, text=True, timeout=600)
    if "@@@ os" not in proc.stdout:
        raise RuntimeError((proc.stderr or proc.stdout).strip()[-300:] or f"ssh exit {proc.returncode}")
    return proc.stdout


def collect(ip: str, name: str) -> dict:
    started = time.monotonic()
    try:
        host = parse(ip, name, ssh(ip))
    except Exception as e:  # one bad host shouldn't stop the map
        host = {"ip": ip, "name": name, "error": f"{type(e).__name__}: {e}"}
    host["collect_seconds"] = round(time.monotonic() - started, 1)
    status = host.get("error") or (
        f"{len(host['services'])} services, {len(host['timers'])} timers, {len(host['containers'])} containers, "
        f"{sum(len(k['objects']) for k in host['k8s'])} k8s objects, {len(host['cron'])} cron, "
        f"{len(host['procs'])} procs")
    print(f"{ip:15} {name:20} {host['collect_seconds']:5.1f}s  {status}", flush=True)
    return host


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="comma-separated IPs (writes a partial snapshot, not latest.json)")
    ap.add_argument("--hosts-from", choices=["prometheus", "hostsconf"], default="prometheus")
    args = ap.parse_args()

    names = hostsconf_names()
    source = args.hosts_from
    if source == "prometheus":
        try:
            ips = grafana_hosts()
        except Exception as e:
            print(f"prometheus unavailable ({e}); falling back to hosts.conf", flush=True)
            ips, source = list(names), "hostsconf"
    else:
        ips = list(names)
    excluded = [ip for ip in ips if ip in EXCLUDE]
    ips = [ip for ip in ips if ip not in EXCLUDE]
    if args.only:
        ips = [ip for ip in ips if ip in args.only.split(",")]

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda ip: collect(ip, names.get(ip, ip)), ips))
    for h in results:  # names for hosts that aren't in hosts.conf come from the host itself
        if h["name"] == h["ip"] and h.get("hostname"):
            h["name"] = h["hostname"]

    by_ip = {h["ip"]: h for h in results}
    try:
        exposure = probe_exposure(by_ip)
    except Exception as e:  # the map is still useful without it
        print(f"exposure probe failed: {type(e).__name__}: {e}", flush=True)
        exposure = {"error": f"{type(e).__name__}: {e}"}
    now = dt.datetime.now()
    snap = {"collected_at": now.isoformat(timespec="seconds"), "collected_ts": time.time(),
            "host_source": source, "excluded": excluded, "hosts": by_ip, "exposure": exposure}
    out = DATA / "servicemap" / "raw"
    out.mkdir(parents=True, exist_ok=True)
    fname = f"{now:%Y-%m-%d_%H%M}{'-partial' if args.only else ''}.json"
    (out / fname).write_text(json.dumps(snap, indent=1))
    if not args.only:
        (out / "latest.json").write_text(json.dumps(snap, indent=1))
    failed = [h["ip"] for h in results if h.get("error")]
    print(f"saved {out / fname}; {len(results) - len(failed)}/{len(results)} hosts ok"
          + (f"; failed: {', '.join(failed)}" if failed else "")
          + (f"; excluded (reserved): {', '.join(excluded)}" if excluded else ""), flush=True)
    if failed and len(failed) == len(results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
