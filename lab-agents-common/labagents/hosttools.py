"""Host tools the lab agents hand to the model (OpenAI function-calling schemas + handlers).

The model decides what to call; this module only enforces the few things that are not up for decision:

  * LINUX HOSTS ONLY. Hosts come from the labinventory; anything whose OS isn't Linux, and the Windows boxes
    listed in BLOCKED, are refused whatever the model asks.
  * DRY-RUN SWITCH. Action tools (apply updates, reboot, restart, shell) only change anything when the caller
    sets `LIVE = True`; otherwise they describe what they would have done.
  * AUDIT LOG. Every action tool call (live or dry-run) is appended to ACTIONS, so reports show what really
    happened, not what the model says happened.

If the model is unreachable nothing here runs: the tools are only ever called from inside the model's loop.
"""
import json
import os
import re
import subprocess
import time

import httpx

from .common import load_inventory, log

# Windows boxes: never patched, rebooted or shelled into by an agent (owner's rule, 2026-12-22).
BLOCKED = {"192.168.1.221": "office-pc (Windows Hyper-V host)", "192.168.1.194": "GPU box (Windows, LM Studio)"}
SELF = "192.168.1.98"  # where the agents run: rebooting it ends the run, so it is scheduled, not immediate
LITELLM_HEALTH = os.environ.get("LITELLM_HEALTH", "http://192.168.1.100:4000/health/liveliness")

SSH_USER = os.environ.get("PATCHRUN_SSH_USER", "mcropsey")
SSH_KEY = os.environ.get("PATCHRUN_SSH_KEY", "/root/.ssh/id_ed25519")
# Runs inside the labagents container as root: -F /dev/null skips the mounted (non-root-owned) ssh_config.
SSH = ["ssh", "-n", "-F", "/dev/null", "-l", SSH_USER, "-i", SSH_KEY,
       "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
       "-o", "UserKnownHostsFile=/root/.ssh/known_hosts", "-o", "StrictHostKeyChecking=accept-new"]

LIVE = False
ALLOW: set = set()  # optional per-run host limit (empty = every Linux host)
ACTIONS: list = []
_INV: dict = {}

DNF_SEC = "sudo -n dnf -q --refresh check-update --security 2>/dev/null | grep -v '^Security:'"
DEB_SEC = r"apt-get -s --with-new-pkgs upgrade 2>/dev/null | grep '^Inst' | grep -E '\([^)]*-security[ ,]'"
DEB_ALL = "apt-get -s --with-new-pkgs upgrade 2>/dev/null | grep '^Inst'"
DEB_APPLY = ("for i in 1 2 3; do sudo -n unattended-upgrade -v 2>&1; rc=$?; [ $rc -eq 0 ] && break; "
             "[ $i -lt 3 ] && sleep 60; done; (exit $rc)")
RPM_REBOOT = ("test \"$(rpm -q --last kernel-core 2>/dev/null | head -1 | awk '{print $1}' | sed s/kernel-core-//)\" "
              "!= \"$(uname -r)\" && echo REBOOT_NEEDED || echo no_reboot_needed")
DEB_REBOOT = "test -f /var/run/reboot-required && echo REBOOT_NEEDED || echo no_reboot_needed"


# ---------- plumbing ----------

def inventory() -> dict:
    if not _INV:
        inv, _ = load_inventory()
        _INV.update(inv)
    return _INV


def _run(ip: str, cmd: str, timeout: int = 120) -> tuple[int, str]:
    try:
        p = subprocess.run(SSH + [ip, cmd], capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"
    except Exception as ex:
        return 1, f"{type(ex).__name__}: {ex}"


class Refused(Exception):
    pass


def resolve(host: str) -> tuple[str, dict]:
    """'192.168.1.103', '.103', '103' or 'hv-rocky-linux-6' -> (ip, inventory entry). Refuses non-Linux."""
    host = str(host).strip().split(" ")[0].strip("()")
    hosts = inventory()["hosts"]
    ip = None
    if re.fullmatch(r"\.?\d{1,3}", host):
        ip = f"192.168.1.{host.lstrip('.')}"
    elif host in hosts or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        ip = host
    else:
        ip = next((k for k, v in hosts.items() if v.get("name") == host), None)
    if ip in BLOCKED:
        raise Refused(f"{ip} is {BLOCKED[ip]}: Windows hosts are off-limits to lab agents")
    if not ip or ip not in hosts:
        raise Refused(f"unknown host {host!r}; call list_hosts for the Linux hosts you may use")
    if ALLOW and ip not in ALLOW:
        raise Refused(f"{ip} is outside this run's host limit ({', '.join(sorted(ALLOW))})")
    h = hosts[ip]
    if "linux" not in (h.get("os") or "").lower() and not re.search(r"rocky|ubuntu|debian|rhel|fedora", (h.get("os") or ""), re.I):
        raise Refused(f"{ip} reports OS {h.get('os')!r}; only Linux hosts are allowed")
    return ip, h


def _deb(h: dict) -> bool:
    return bool(re.search(r"ubuntu|debian", h.get("os") or "", re.I))


def _who(ip: str, h: dict) -> str:
    return f"{h.get('name', ip)} ({ip})"


def _record(tool: str, ip: str, h: dict, detail: str, ok: bool, out: str = "") -> None:
    ACTIONS.append({"time": time.strftime("%H:%M:%S"), "tool": tool, "host": _who(ip, h), "live": LIVE,
                    "ok": ok, "detail": detail, "output_tail": out[-600:]})
    log(f"ACTION {tool} {_who(ip, h)} live={LIVE} ok={ok}: {detail}")


def _tail(text: str, n: int = 1800) -> str:
    return text if len(text) <= n else "...\n" + text[-n:]


# ---------- read-only tools ----------

def list_hosts() -> str:
    rows = []
    for ip, h in sorted(inventory()["hosts"].items(), key=lambda kv: [int(x) for x in kv[0].split(".")]):
        if ip in BLOCKED or (ALLOW and ip not in ALLOW):
            continue
        rows.append(f"{ip} {h.get('name', '?')} os={h.get('os', '?')} kernel={h.get('kernel', '?')} "
                    f"pending_updates={len(h.get('updates', []))} reboot_required={h.get('reboot_required')}"
                    + (f" UNREACHABLE: {h['error']}" if h.get("error") else ""))
    return (f"Linux hosts from labinventory {inventory().get('collected_at')} (Windows hosts are excluded):\n"
            + "\n".join(rows))


def host_status(host: str) -> str:
    ip, h = resolve(host)
    rc, out = _run(ip, "hostname; uname -r; uptime -p; (systemctl --failed --no-legend --plain | head -10); "
                       + (DEB_REBOOT if _deb(h) else RPM_REBOOT), 60)
    return f"{_who(ip, h)} rc={rc}\n{_tail(out)}"


def list_security_updates(host: str) -> str:
    ip, h = resolve(host)
    if _deb(h):
        rc, out = _run(ip, "sudo -n apt-get update -qq >/dev/null 2>&1; " + DEB_SEC + " | sed 's/^Inst //' | head -60", 300)
    else:
        rc, out = _run(ip, f"{DNF_SEC} | awk 'NF>=3{{print $1, $2}}' | head -60", 300)
    lines = [l for l in out.splitlines() if l.strip()]
    return f"{_who(ip, h)}: {len(lines)} pending security update(s)\n" + "\n".join(lines) if rc in (0, 100) or lines \
        else f"{_who(ip, h)}: check failed rc={rc}: {_tail(out, 400)}"


def package_version(host: str, package: str) -> str:
    ip, h = resolve(host)
    pkg = re.sub(r"[^A-Za-z0-9._+-]", "", package)
    cmd = (f"dpkg-query -W -f='${{Package}} ${{Version}}\\n' '{pkg}*' 2>/dev/null | head -10" if _deb(h)
           else f"rpm -qa '{pkg}*' 2>/dev/null | head -10")
    rc, out = _run(ip, cmd, 60)
    return f"{_who(ip, h)}: " + (out or f"no installed package matching {pkg!r}")


def advisories_for_cve(host: str, cve: str) -> str:
    ip, h = resolve(host)
    cve = re.sub(r"[^A-Z0-9-]", "", cve.upper())
    if _deb(h):
        rc, out = _run(ip, f"zgrep -l '{cve}' /usr/share/doc/*/changelog.Debian.gz 2>/dev/null | head -5", 120)
        return f"{_who(ip, h)}: installed package changelogs mentioning {cve}:\n" + (out or "none (not fixed in any installed package)")
    rc, out = _run(ip, f"sudo -n dnf -q updateinfo list --cve {cve} --all 2>/dev/null | head -20", 180)
    return f"{_who(ip, h)}: Rocky advisories for {cve} (i = installed, blank = pending):\n" + (out or "no advisory references it")


def list_services(host: str) -> str:
    ip, h = resolve(host)
    rc, out = _run(ip, "systemctl list-units --type=service --state=running --no-legend --plain | awk '{print $1}' | head -80; "
                       "echo '--- containers'; (sudo -n podman ps --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null; "
                       "command -v docker >/dev/null && ! docker --version | grep -qi podman && "
                       "sudo -n docker ps --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null) | head -40", 60)
    return f"{_who(ip, h)}\n{_tail(out, 3000)}"


def service_details(host: str, name: str) -> str:
    ip, h = resolve(host)
    n = re.sub(r"[^A-Za-z0-9@._:-]", "", name)
    rc, out = _run(ip, f"systemctl status '{n}' --no-pager -n 5 2>/dev/null | head -25 || true; "
                       f"sudo -n podman inspect '{n}' --format "
                       "'image={{.ImageName}} created={{.Created}} cmd={{.Config.Cmd}} ports={{.HostConfig.PortBindings}}' 2>/dev/null; "
                       f"sudo -n ss -ltnp 2>/dev/null | grep -i '{n.split('.')[0][:15]}' | head -5", 60)
    return f"{_who(ip, h)} {n}\n{_tail(out, 2500) or 'nothing found by that name'}"


def listening_ports(host: str) -> str:
    ip, h = resolve(host)
    rc, out = _run(ip, "sudo -n ss -ltnpH 2>/dev/null | awk '{print $4, $6}' | sort -u | head -60", 60)
    return f"{_who(ip, h)} listening TCP ports:\n{out or 'none / no permission'}"


def nvd_cve(cve: str) -> str:
    cve = re.sub(r"[^A-Z0-9-]", "", cve.upper())
    r = httpx.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve}, timeout=60,
                  headers={"User-Agent": "lab-agents/1.0"})
    if r.status_code != 200:
        return f"NVD HTTP {r.status_code}"
    v = (r.json().get("vulnerabilities") or [{}])[0].get("cve", {})
    desc = next((d["value"] for d in v.get("descriptions", []) if d["lang"] == "en"), "")
    metrics = v.get("metrics", {})
    score = next((m[0]["cvssData"] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30") if (m := metrics.get(k))), {})
    cpes = [m["criteria"] + " " + " ".join(f"{k}={m[k]}" for k in ("versionStartIncluding", "versionEndExcluding",
                                                                   "versionEndIncluding") if m.get(k))
            for c in v.get("configurations", []) for n in c.get("nodes", []) for m in n.get("cpeMatch", []) if m.get("vulnerable")]
    return json.dumps({"id": cve, "published": v.get("published"), "status": v.get("vulnStatus"),
                       "cvss": score.get("baseScore"), "severity": score.get("baseSeverity"),
                       "description": desc[:800], "affected_cpes": cpes[:12]}, indent=1)


_KEV: list = []


def kev_lookup(cve: str) -> str:
    if not _KEV:
        _KEV.extend(httpx.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                              headers={"User-Agent": "curl/7.76.1"}, timeout=60).json()["vulnerabilities"])
    cve = cve.upper().strip()
    v = next((x for x in _KEV if x["cveID"] == cve), None)
    return json.dumps(v, indent=1) if v else f"{cve} is not in the CISA KEV catalog"


# ---------- action tools (gated by LIVE) ----------

def apply_security_updates(host: str, reason: str, all_packages: bool = False) -> str:
    ip, h = resolve(host)
    if _deb(h):
        cmd = ("sudo -n sh -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get -y upgrade' 2>&1"
               if all_packages else "sudo -n apt-get update -qq 2>&1; " + DEB_APPLY)
    else:
        cmd = f"sudo -n dnf -y --refresh update {'' if all_packages else '--security'} 2>&1"
    what = f"{'all' if all_packages else 'security'} updates; reason: {reason}"
    if not LIVE:
        _record("apply_security_updates", ip, h, "DRY-RUN " + what, True)
        preview = ((DEB_ALL if all_packages else DEB_SEC) if _deb(h)
                   else ("sudo -n dnf -q --refresh check-update 2>/dev/null | grep -v '^Security:'" if all_packages else DNF_SEC))
        rc, out = _run(ip, preview + " | head -80", 300)
        return f"DRY-RUN: nothing changed on {_who(ip, h)}. Would install:\n{_tail(out, 1500) or 'nothing pending'}"
    rc, out = _run(ip, cmd, 2400)
    _, after = _run(ip, DEB_REBOOT if _deb(h) else RPM_REBOOT, 60)
    _record("apply_security_updates", ip, h, what, rc == 0, out)
    return f"{_who(ip, h)} rc={rc} ({'ok' if rc == 0 else 'FAILED'}); after: {after}\n{_tail(out, 1500)}"


def _wait_ssh(ip: str, up: bool, limit: int) -> bool:
    end = time.time() + limit
    while time.time() < end:
        rc, _ = _run(ip, "true", 15)
        if (rc == 0) == up:
            return True
        time.sleep(10)
    return False


def _wait_litellm(limit: int = 420) -> bool:
    end = time.time() + limit
    while time.time() < end:
        try:
            if httpx.get(LITELLM_HEALTH, timeout=5).status_code == 200:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(10)
    return False


def reboot_host(host: str, reason: str) -> str:
    ip, h = resolve(host)
    _, need = _run(ip, DEB_REBOOT if _deb(h) else RPM_REBOOT, 60)
    if not LIVE:
        _record("reboot_host", ip, h, f"DRY-RUN reboot; reason: {reason}; host says {need}", True)
        return f"DRY-RUN: {_who(ip, h)} was not rebooted (host currently reports {need})."
    if ip == SELF:
        rc, out = _run(ip, "sudo -n shutdown -r +5 'lab agent scheduled reboot after patching'", 60)
        _record("reboot_host", ip, h, f"scheduled in 5 min (this is the agents' own host); reason: {reason}", rc == 0, out)
        return (f"{_who(ip, h)} is this agent's own host: reboot SCHEDULED in 5 minutes (rc={rc}). "
                "Do not call any more tools on it; finish your report now.")
    _, before = _run(ip, "sudo -n podman ps --format '{{.Names}}' 2>/dev/null | sort | tr '\\n' ' '", 60)
    _run(ip, "sudo -n systemctl reboot", 30)
    went_down = _wait_ssh(ip, up=False, limit=180)
    back = _wait_ssh(ip, up=True, limit=900)
    if not back:
        _record("reboot_host", ip, h, f"rebooted but NOT back after 15 min; reason: {reason}", False)
        return f"{_who(ip, h)} rebooted but did NOT come back within 15 minutes. Stop and report this."
    time.sleep(30)  # let units/containers start
    _, after = _run(ip, "uname -r; uptime -p; echo failed: $(systemctl --failed --no-legend --plain | awk '{print $1}' | tr '\\n' ' '); "
                        "echo containers: $(sudo -n podman ps --format '{{.Names}}' 2>/dev/null | sort | tr '\\n' ' ')", 60)
    gw = ""
    if ip == "192.168.1.100":
        gw = " LiteLLM back: " + ("yes" if _wait_litellm() else "NO (model calls may fail)")
    _record("reboot_host", ip, h, f"reboot ok (went down: {went_down}); reason: {reason}", True, after)
    return f"{_who(ip, h)} is back.{gw}\nbefore containers: {before}\nafter: {after}"


def restart_service(host: str, service: str, reason: str) -> str:
    ip, h = resolve(host)
    s = re.sub(r"[^A-Za-z0-9@._:-]", "", service)
    if not LIVE:
        _record("restart_service", ip, h, f"DRY-RUN restart {s}; reason: {reason}", True)
        return f"DRY-RUN: {s} on {_who(ip, h)} was not restarted."
    rc, out = _run(ip, f"sudo -n systemctl restart '{s}' 2>&1 || sudo -n podman restart '{s}' 2>&1; "
                       f"systemctl is-active '{s}' 2>/dev/null || sudo -n podman ps --filter name='{s}' --format '{{{{.Status}}}}'", 180)
    _record("restart_service", ip, h, f"restart {s}; reason: {reason}", rc == 0, out)
    return f"{_who(ip, h)} restart {s}: rc={rc}\n{_tail(out, 1000)}"


def run_shell(host: str, command: str, reason: str) -> str:
    ip, h = resolve(host)
    if not LIVE:
        _record("run_shell", ip, h, f"DRY-RUN `{command[:200]}`; reason: {reason}", True)
        return f"DRY-RUN: `{command}` was not run on {_who(ip, h)}."
    rc, out = _run(ip, command, 600)
    _record("run_shell", ip, h, f"`{command[:200]}`; reason: {reason}", rc == 0, out)
    return f"{_who(ip, h)} rc={rc}\n{_tail(out, 2500)}"


# ---------- schemas ----------

def _fn(name: str, desc: str, props: dict, required: list) -> dict:
    return {"type": "function", "function": {"name": name, "description": desc,
            "parameters": {"type": "object", "properties": props, "required": required}}}


_HOST = {"host": {"type": "string", "description": "IP (e.g. 192.168.1.103) or inventory host name"}}
_REASON = {"reason": {"type": "string", "description": "why you are doing this (goes in the audit log)"}}

SCHEMAS = {
    "list_hosts": _fn("list_hosts", "List the Linux lab hosts you may act on, with OS, kernel, pending update count "
                      "and reboot flag from the latest inventory.", {}, []),
    "host_status": _fn("host_status", "Live status of one host: kernel, uptime, failed units, whether a reboot is "
                       "needed for a newer kernel.", _HOST, ["host"]),
    "list_security_updates": _fn("list_security_updates", "Live list of pending SECURITY updates on one host "
                                 "(dnf --security or apt -security pocket).", _HOST, ["host"]),
    "package_version": _fn("package_version", "Installed version(s) of a package on one host (rpm/dpkg, prefix match).",
                           {**_HOST, "package": {"type": "string"}}, ["host", "package"]),
    "advisories_for_cve": _fn("advisories_for_cve", "On one host: Rocky/RHEL advisories that fix a CVE and whether "
                              "they are installed (Ubuntu: installed changelogs that mention it).",
                              {**_HOST, "cve": {"type": "string"}}, ["host", "cve"]),
    "list_services": _fn("list_services", "Running systemd services and containers on one host.", _HOST, ["host"]),
    "service_details": _fn("service_details", "systemctl status / podman inspect / listening ports for one "
                           "service or container on one host.", {**_HOST, "name": {"type": "string"}}, ["host", "name"]),
    "listening_ports": _fn("listening_ports", "Listening TCP ports and owning processes on one host.", _HOST, ["host"]),
    "nvd_cve": _fn("nvd_cve", "NVD record for one CVE: CVSS, description, affected CPE/version ranges.",
                   {"cve": {"type": "string"}}, ["cve"]),
    "kev_lookup": _fn("kev_lookup", "Whether a CVE is in CISA's Known Exploited Vulnerabilities catalog, with details.",
                      {"cve": {"type": "string"}}, ["cve"]),
    "apply_security_updates": _fn("apply_security_updates", "INSTALL pending security updates on one host as root "
                                  "(dnf update --security / unattended-upgrade). all_packages=true installs every update.",
                                  {**_HOST, **_REASON, "all_packages": {"type": "boolean"}}, ["host", "reason"]),
    "reboot_host": _fn("reboot_host", "REBOOT one host and wait for it to come back; reports kernel, failed units and "
                       "containers afterwards. The agents' own host (192.168.1.98) is scheduled 5 min out instead.",
                       {**_HOST, **_REASON}, ["host", "reason"]),
    "restart_service": _fn("restart_service", "Restart a systemd unit or podman container on one host.",
                           {**_HOST, "service": {"type": "string"}, **_REASON}, ["host", "service", "reason"]),
    "run_shell": _fn("run_shell", "Run an arbitrary shell command on one host as the lab user (sudo -n available). "
                     "Returns exit code and output.", {**_HOST, "command": {"type": "string"}, **_REASON},
                     ["host", "command", "reason"]),
}
HANDLERS = {"list_hosts": list_hosts, "host_status": host_status, "list_security_updates": list_security_updates,
            "package_version": package_version, "advisories_for_cve": advisories_for_cve, "list_services": list_services,
            "service_details": service_details, "listening_ports": listening_ports, "nvd_cve": nvd_cve,
            "kev_lookup": kev_lookup, "apply_security_updates": apply_security_updates, "reboot_host": reboot_host,
            "restart_service": restart_service, "run_shell": run_shell}


def toolset(*names: str) -> tuple[list, dict]:
    """(schemas, handlers) for the named tools; handlers turn Refused into a message for the model."""
    def wrap(fn):
        def call(**kw):
            try:
                return fn(**kw)
            except Refused as r:
                return f"REFUSED: {r}"
        return call
    return [SCHEMAS[n] for n in names], {n: wrap(HANDLERS[n]) for n in names}
