"""cvewatch-agent: match newly published CVEs against the software actually running in the lab.

1. Pulls CVEs published in the look-back window from the NVD API and recent CISA KEV additions.
2. Pre-filters them against the lab inventory (packages, container images, k8s images) by product name.
3. Groups matches by lab product and asks the model to judge each group (affected / possibly / not affected)
   using installed versions, and cross-checks Rocky security advisories that already ship a fix.
4. Emails only when something in the lab is (possibly) affected, unless --always-email.

Usage: python -m labagents.cvewatch [--hours N] [--no-email] [--always-email] [--to ADDR]

Without --hours the window starts where the last successful run's window ended (state/cvewatch.json),
so a missed or failed run leaves no gap; at least 24h, at most NVD's 120-day limit.
"""
import argparse
import datetime as dt
import json
import re
import time

import httpx

from . import hosttools
from .common import DATA, LAB_HOSTS, MAIL_TO, Agent, card, e, load_inventory, log, page, save_report, send_mail, table

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_GROUPS = 15
STATE = DATA / "state" / "cvewatch.json"
MAX_HOURS = 120 * 24  # NVD rejects pubStartDate..pubEndDate ranges over 120 days

# NVD product names that differ from package / image names.
ALIASES = {
    "linux_kernel": "kernel", "linux kernel": "kernel", "linux": "kernel", "linux_linux": "kernel", "openssh": "openssh", "openssl": "openssl",
    "http_server": "httpd", "node.js": "nodejs", "postgresql": "postgres", "mongodb": "mongo",
    "kong_gateway": "kong", "kubernetes": "k8s", "ingress-nginx": "ingress-nginx", "glibc": "glibc",
    "bind": "bind", "bind 9": "bind", "sudo": "sudo", "polkit": "polkit", "systemd": "systemd",
    "docker": "docker", "moby": "docker", "containerd": "containerd", "runc": "runc", "podman": "podman",
    "python": "python3", "cpython": "python3", "git": "git", "curl": "curl", "libcurl": "curl", "xz": "xz",
    "grafana": "grafana", "loki": "loki", "prometheus": "prometheus", "alertmanager": "alertmanager",
    "jenkins": "jenkins", "litellm": "litellm", "chroma": "chromadb", "searxng": "searxng", "nginx": "nginx",
    "cadvisor": "cadvisor", "k3s": "k3s", "microk8s": "microk8s", "juice_shop": "juice-shop",
    "cloudflared": "cloudflared", "twingate": "twingate", "samba": "samba", "vim": "vim", "rsync": "rsync",
}
# Names worth matching in free-text descriptions (CVEs awaiting analysis often have no product data).
# Kept short: generic package names ("file", "less", "time") would match everything.
NOTABLE = {"openssh", "openssl", "sudo", "glibc", "systemd", "polkit", "curl", "podman", "runc", "containerd",
           "docker", "kernel", "nginx", "ingress-nginx", "httpd", "bind", "samba", "git", "xz", "python3",
           "nodejs", "postgres", "mongo", "kong", "jenkins", "grafana", "loki", "prometheus", "alertmanager",
           "litellm", "chromadb", "searxng", "cadvisor", "k3s", "microk8s", "k8s", "cloudflared", "twingate",
           "juice-shop", "vim", "rsync", "cockpit", "firewalld", "nftables", "dnsmasq", "chrony", "pam"}
DESC_PATTERNS = {"kernel": r"\bLinux kernel\b", "k8s": r"\bKubernetes\b", "httpd": r"\bApache HTTP Server\b",
                 "python3": r"\b(CPython|Python interpreter)\b", "nodejs": r"\bNode\.js\b",
                 "postgres": r"\bPostgreSQL\b", "mongo": r"\bMongoDB\b", "bind": r"\bBIND 9\b"}

SYSTEM = f"""You are a vulnerability analyst for a home lab used for API-security demos.

Lab hosts:
{LAB_HOSTS}

You get newly published CVEs that a pre-filter matched to software installed in the lab, grouped by lab
product, with the installed versions and where they run. For each GROUP decide whether the lab is exposed:
- "affected": the product matches and an installed version is in an affected range (or no range is given
  and the product clearly matches).
- "possibly": the product matches but the version or configuration can't be confirmed from the data.
- "not_affected": wrong product (name collision, e.g. a WordPress plugin that merely mentions nginx), or every
  installed version is outside the affected ranges.
Rocky/RHEL packages carry backported fixes, so an upstream version number alone is weak evidence: if a
"rocky_fix_available" advisory is listed, say so and recommend the dnf update. KEV = known exploited, rate it up.
Vendor version lists marked "listed versions only, no ranges" are often incomplete (a few releases named where
whole branches are affected): never rule a CVE out because the installed version isn't in such a list - call it
"possibly" and check the nvd_cve tool or the description for real ranges. Only exclude on explicit ranges.
Each CVE counts on its own: if any one CVE in a group affects the lab, the group is "affected" - and name that CVE.
"[exposure: internet]" on an install means servicemap verified it answers requests from outside the lab: raise
severity one level for remotely exploitable CVEs and say so in "why". "published" = behind a closed public entry.
Keep text short: this is a triage list, not an essay.
You have read-only tools: use them to settle "possibly" cases instead of guessing - check the installed
version on a host, whether a Rocky advisory already fixes the CVE there, the NVD version ranges, and KEV status.
A handful of calls; don't re-check what the data already settles.

Reply with ONLY this JSON:
{{"summary": "2-3 sentences for the owner",
 "findings": [{{"product": "group product", "verdict": "affected|possibly|not_affected",
               "severity": "critical|high|medium|low", "cves": ["the CVEs in this group that matter, worst first"],
               "hosts": ["name (ip)"], "installed": "version(s)", "why": "1-2 sentences",
               "action": "concrete fix or check, empty if not affected"}}]}}
One finding per group. Order: affected, possibly, not_affected; then by severity."""


def norm(name: str) -> str:
    name = name.lower().strip()
    return ALIASES.get(name, ALIASES.get(name.replace("_", " "), ALIASES.get(
        name.replace(" ", "_"), name.replace("_", "-").replace(" ", "-"))))


# Words vendors append to a product name that don't change which software it is ("Grafana OSS",
# "Jenkins Enterprise", "Kong Gateway (OSS)"). Stripped before matching; the model judge still
# checks the version ranges, so an over-eager match costs a line in the triage list, not a false alarm.
EDITION_WORDS = {"oss", "enterprise", "community", "edition", "server", "ce", "ee", "open", "source", "core",
                 "self-managed", "self-hosted", "on-premises", "on-prem", "software", "platform", "project"}
PRODUCT_CACHE = DATA / "state" / "cvewatch_products.json"
RESOLVE_BATCH = 150
RESOLVE_MAX = 900  # distinct unknown vendor/product pairs sent to the model per run; the rest use the description


def product_keys(vendor: str, product: str) -> set:
    """Lab-index keys a vendor/product pair may refer to, without a model."""
    keys = {norm(product), norm(f"{vendor}_{product}")}
    words = [w for w in re.split(r"[\s_()]+", product.lower()) if w]
    core = [w for w in words if w not in EDITION_WORDS]
    if core and core != words:
        keys.add(norm(" ".join(core)))
    if core and vendor and core[0] == vendor.lower().split()[0] and len(core) == 1:
        keys.add(norm(core[0]))  # "Grafana" / "Grafana OSS" by vendor Grafana -> grafana
    return {k for k in keys if k}


RESOLVE_SYSTEM = """You normalize software names from CVE records so they can be matched against an inventory of
Linux packages (rpm/dpkg names) and container image names.
For each "vendor | product" line give the names this software is commonly installed under: the upstream project
name plus typical package or container image names, lowercase, at most 4 (e.g. "Grafana Labs | Grafana OSS" ->
["grafana", "grafana-server"]; "OpenSSH | OpenSSH Server" -> ["openssh", "openssh-server"]).
Give [] for things that are not installable software on a Linux host: hardware, firmware, routers/appliances,
phones, Windows-only or macOS-only apps, SaaS services, and WordPress/Joomla/Drupal plugins or themes.
Reply with ONLY a JSON object mapping each input line, copied exactly, to its list."""


def resolve_products(agent, pairs: set) -> dict:
    """Model-assisted names for vendor/product pairs the static rules didn't match; cached across runs.

    Returns {"vendor | product": [names]}. Pairs the model couldn't be asked about are absent, so callers
    can fall back to the description match for them."""
    try:
        cache = json.loads(PRODUCT_CACHE.read_text())
    except (OSError, ValueError):
        cache = {}
    todo = sorted(p for p in pairs if p not in cache)[:RESOLVE_MAX]
    for i in range(0, len(todo), RESOLVE_BATCH):
        batch = todo[i:i + RESOLVE_BATCH]
        try:
            answer = agent.ask_json(RESOLVE_SYSTEM, "\n".join(batch))
        except Exception as ex:  # model down or unusable: keep going, unresolved pairs use the description
            log(f"product resolver batch {i // RESOLVE_BATCH + 1} failed: {type(ex).__name__}: {ex}")
            break
        for p in batch:
            names = answer.get(p) if isinstance(answer, dict) else None
            if isinstance(names, list):
                cache[p] = [str(n).lower().strip() for n in names if str(n).strip()][:4]
    if todo:
        PRODUCT_CACHE.parent.mkdir(parents=True, exist_ok=True)
        PRODUCT_CACHE.write_text(json.dumps(cache, indent=0, sort_keys=True))
        log(f"product resolver: {len(todo)} new pairs asked, {sum(1 for p in todo if p in cache)} answered, "
            f"cache {len(cache)}")
    return {p: cache[p] for p in pairs if p in cache}


def image_product(image: str) -> str:
    repo = image.split("@")[0].rsplit(":", 1)[0] if ":" in image.split("/")[-1] else image.split("@")[0]
    return norm(repo.split("/")[-1])


def image_products(image: str) -> set:
    """image_product plus notable products named inside a custom image name: locally built images like
    myjenkins-noname or kong-noname would otherwise never match Jenkins or Kong CVEs."""
    base = image_product(image)
    found = {base}
    tokens = set(re.split(r"[-_.]", base))
    for name in NOTABLE:
        if name in tokens or (len(name) >= 4 and name in base):
            found.add(name)
    return found


def load_exposure() -> dict:
    """(host ip, container name) -> exposure tier, from servicemap's private security.json (05:40, before us)."""
    try:
        sec = json.loads((DATA / "servicemap" / "site" / "security.json").read_text())
    except (OSError, ValueError):
        return {}
    return {(x["host"], x["name"]): x["tier"] for x in sec.get("exposure", [])}


def build_index(inv: dict) -> dict:
    """product -> list of {host, kind, name, version[, exposure]} across the lab."""
    index: dict = {}
    exposure = load_exposure()

    def add(product, entry):
        index.setdefault(product, []).append(entry)

    for ip, h in inv["hosts"].items():
        if h.get("error"):
            continue
        who = f"{h['name']} ({ip})"
        for pkg, ver in h.get("packages", {}).items():
            entry = {"host": who, "kind": "package", "name": pkg, "version": ver}
            add(norm(pkg), entry)
            base = re.split(r"[-.]", pkg)[0]  # openssh-server -> openssh, containerd.io -> containerd
            if base != pkg and base in NOTABLE and base != "kernel":
                add(base, entry)
        if h.get("kernel"):
            add("kernel", {"host": who, "kind": "kernel", "name": "running kernel", "version": h["kernel"]})
        for c in h.get("containers", []):
            tag = c["image"].rsplit(":", 1)[1] if ":" in c["image"].split("/")[-1] else "latest"
            entry = {"host": who, "kind": "container", "name": c["name"],
                     "version": f"{c['image']} (tag {tag}, built {c.get('created', '?')[:10]})"}
            if (ip, c["name"]) in exposure:
                entry["exposure"] = exposure[(ip, c["name"])]
            for product in image_products(c["image"]):
                add(product, entry)
        for k in h.get("k8s", []):
            entry = {"host": who, "kind": "k8s pod", "name": k["pod"], "version": k["image"]}
            for product in image_products(k["image"]):
                add(product, entry)
        if h.get("k8s"):
            add("k8s", {"host": who, "kind": "kubernetes node", "name": "microk8s",
                        "version": "see host"})
    return index


def window_start(end: dt.datetime, hours: int | None) -> dt.datetime:
    """--hours if given, else the end of the last successful window (no gap after a missed run)."""
    if hours:
        return end - dt.timedelta(hours=hours)
    start = end - dt.timedelta(hours=24)
    try:
        last = dt.datetime.fromisoformat(json.loads(STATE.read_text())["window_end"])
        start = min(start, last)
    except (OSError, ValueError, KeyError) as ex:
        log(f"no usable state at {STATE} ({ex}); using last 24h")
    return max(start, end - dt.timedelta(hours=MAX_HOURS))


def fetch_nvd(client: httpx.Client, start: dt.datetime, end: dt.datetime) -> list:
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    out, idx = [], 0
    while True:
        for attempt in range(4):
            try:
                r = client.get(NVD, params={"pubStartDate": start.strftime(fmt), "pubEndDate": end.strftime(fmt),
                                            "resultsPerPage": 2000, "startIndex": idx})
            except httpx.TransportError:  # big NVD pages sometimes time out or get cut off: retry, raise on the last try
                if attempt == 3:
                    raise
                time.sleep(10 * (attempt + 1))
                continue
            if r.status_code in (403, 429, 503):  # NVD rate limit without an API key: back off
                time.sleep(10 * (attempt + 1))
                continue
            r.raise_for_status()
            break
        else:
            r.raise_for_status()
        d = r.json()
        out += [v["cve"] for v in d.get("vulnerabilities", [])]
        idx += d.get("resultsPerPage", 0)
        if idx >= d.get("totalResults", 0) or not d.get("resultsPerPage"):
            return out
        time.sleep(6)


def cve_products(cve: dict) -> list:
    """(vendor, product, versions-text) from the new 'affected' block or legacy CPE configurations."""
    prods = []
    for a in cve.get("affected") or []:
        for ad in a.get("affectedData") or []:
            vers = []
            for v in ad.get("versions") or []:
                if v.get("status") == "affected":
                    rng = v.get("version", "")
                    for k, sym in (("lessThan", "<"), ("lessThanOrEqual", "<=")):
                        if v.get(k):
                            rng = f"{rng}..{sym}{v[k]}" if rng not in ("", "0", "*") else f"{sym}{v[k]}"
                    vers.append(rng)
            text = ", ".join(vers[:8]) + (f" (+{len(vers) - 8} more)" if len(vers) > 8 else "")
            if vers and not any(sym in v for v in vers for sym in ("<", "..")):
                # Point versions with no ranges: vendors often list only a few releases (CVE-2026-142621
                # named 12.1.10..13.0.0 while 13.2.0-13.2.8 were affected), so this is not an exhaustive list.
                text += " [listed versions only, no ranges: not exhaustive]"
            prods.append((ad.get("vendor") or "", ad.get("product") or ad.get("packageName") or "", text))
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable"):
                    p = m["criteria"].split(":")
                    rng = "".join(f"{sym}{m[k]} " for k, sym in (("versionStartIncluding", ">="), ("versionEndExcluding", "<"),
                                                                  ("versionEndIncluding", "<=")) if m.get(k))
                    prods.append((p[3], p[4], (rng or p[5]).strip()))
    return prods


def cvss(cve: dict) -> tuple[float, str]:
    best = (0.0, "")
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(key, []):
            d = m["cvssData"]
            if d.get("baseScore", 0) > best[0]:
                best = (d["baseScore"], d.get("baseSeverity", ""))
    return best


def installs_summary(entries: list) -> list:
    """Compress install entries to "name version: hosts" lines."""
    by_ver: dict = {}
    for i in entries:
        reach = f" [exposure: {i['exposure']}]" if i.get("exposure") in ("internet", "published") else ""
        by_ver.setdefault(f"{i['kind']} {i['name']} {i['version']}{reach}", []).append(i["host"].split(" ")[0])
    return [f"{k}: {', '.join(sorted(set(v)))}" for k, v in sorted(by_ver.items())][:10]


def match(cves: list, kev: list, index: dict, inv: dict, agent=None) -> tuple[list, dict]:
    """Return candidate groups, one per lab product, each holding its worst CVEs.

    Matching order per CVE: static product keys -> model-resolved names (only for pairs the static rules
    missed, when an agent is given) -> free-text description, when there is no product data or the model
    couldn't be asked about it."""
    kev_ids = {v["cveID"]: v for v in kev}
    fixes: dict = {}
    for ip, h in inv["hosts"].items():
        for s in h.get("security_cves", []):
            fixes.setdefault(s["cve"], set()).add(f"{h['name']}: {s['package']} ({s['severity']})")
    groups: dict = {}

    def add(product: str, item: dict):
        groups.setdefault(product, []).append(item)

    prods_by_cve = {cve["id"]: cve_products(cve) for cve in cves}
    unmatched = {f"{v} | {p}" for prods in prods_by_cve.values() for v, p, _ in prods
                 if not (product_keys(v, p) & index.keys())}
    resolved = resolve_products(agent, unmatched) if agent and unmatched else {}
    rstats = {"pairs_unmatched": len(unmatched), "pairs_resolved": len(resolved), "llm_matches": 0}

    for cve in cves:
        desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        prods = prods_by_cve[cve["id"]]
        hits = {name for vendor, product, _ in prods for name in product_keys(vendor, product) if name in index}
        via = "product data"
        if not hits and prods:
            hits = {norm(n) for v, p, _ in prods for n in resolved.get(f"{v} | {p}", []) if norm(n) in index}
            via = "product data (model-resolved name)"
            rstats["llm_matches"] += bool(hits)
        asked = all(f"{v} | {p}" in resolved for v, p, _ in prods)
        if not hits and (not prods or not asked):  # free text: no product data, or the model couldn't be asked
            hits = {name for name in NOTABLE & index.keys()
                    if re.search(DESC_PATTERNS.get(name, rf"\b{re.escape(name)}\b"), desc, re.I)}
            via = "description only"
        score, _ = cvss(cve)
        for name in hits:
            add(name, {"cve": cve["id"], "cvss": score, "kev": cve["id"] in kev_ids, "via": via,
                       "affected": [f"{v} {p} {r}".strip() for v, p, r in prods][:3], "description": desc[:300],
                       "rocky_fix_available": sorted(fixes.get(cve["id"], []))[:4]})
    # KEV additions outside this NVD window (older CVEs newly added to KEV)
    seen = {i["cve"] for items in groups.values() for i in items}
    for cid, v in kev_ids.items():
        name = next((n for n in sorted(product_keys(v["vendorProject"], v["product"]) | {norm(v["vendorProject"])})
                     if n in index), None)
        if cid not in seen and name:
            add(name, {"cve": cid, "cvss": None, "kev": True, "via": "KEV product",
                       "affected": [f"{v['vendorProject']} {v['product']}"],
                       "description": f"{v['vulnerabilityName']}: {v['shortDescription']}"[:300],
                       "rocky_fix_available": sorted(fixes.get(cid, []))[:4]})
    out = []
    for product, items in groups.items():
        items.sort(key=lambda i: (-i["kev"], -bool(i["rocky_fix_available"]), -(i["cvss"] or 0)))
        out.append({"product": product, "total_cves": len(items), "kev": any(i["kev"] for i in items),
                    "max_cvss": max((i["cvss"] or 0) for i in items), "lab_installs": installs_summary(index[product]),
                    "cves": items[:6]})
    out.sort(key=lambda g: (-g["kev"], -g["max_cvss"], -g["total_cves"]))
    stats = {"cves_matched": sum(g["total_cves"] for g in out), "groups_dropped": max(0, len(out) - MAX_GROUPS),
             **rstats}
    return out[:MAX_GROUPS], stats


def render(result: dict, groups: list, stats: dict, hours: int, n_cves: int, n_kev: int, footer: str) -> str:
    by_product = {g["product"]: g for g in groups}
    verdicts: dict = {"affected": [], "possibly": [], "not_affected": []}
    for f in result.get("findings", []):
        verdicts.setdefault(f.get("verdict", "possibly"), []).append(f)
    parts = [f'<p>{e(result.get("summary"))}</p>']
    for verdict, label in (("affected", "Affected"), ("possibly", "Possibly affected")):
        if not verdicts.get(verdict):
            continue
        parts.append(f"<h3>{label} ({len(verdicts[verdict])})</h3>")
        for f in verdicts[verdict]:
            g = by_product.get(f.get("product"), {})
            cves = f.get("cves") or [i["cve"] for i in g.get("cves", [])]
            meta = " · ".join(filter(None, [f"max CVSS {g['max_cvss']}" if g.get("max_cvss") else "",
                                            "CISA KEV" if g.get("kev") else "",
                                            f"{g.get('total_cves', len(cves))} CVEs", ", ".join(f.get("hosts", []))]))
            links = " ".join(f'<a href="https://nvd.nist.gov/vuln/detail/{e(c)}">{e(c)}</a>' for c in cves[:8])
            body = (f'<div>{e(f.get("why"))}</div><div style="font-size:13px;color:#4a5568">Installed: '
                    f'{e(f.get("installed"))}</div>'
                    + (f'<div style="margin-top:4px"><b>Action:</b> {e(f["action"])}</div>' if f.get("action") else "")
                    + f'<div style="font-size:12px;margin-top:4px">{links}</div>')
            parts.append(card(f.get("severity", "medium"), str(f.get("product", "")), body, meta))
    if verdicts.get("not_affected"):
        parts.append("<h3>Checked, not affected</h3>" + table(
            ["Product", "CVEs", "Why not"],
            [[e(f.get("product")), e(", ".join((f.get("cves") or [])[:3])), e(f.get("why"))]
             for f in verdicts["not_affected"]]))
    parts.append(f'<p style="font-size:13px;color:#4a5568">Window: last {hours}h · {n_cves} new CVEs on NVD, '
                 f'{n_kev} recent KEV additions · {stats["cves_matched"]} CVEs matched {len(groups)} lab products</p>')
    return page(f"CVE watch: {dt.datetime.now():%a %b %d}", "".join(parts), footer)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, help="look-back window (default: since the last successful run, min 24h)")
    ap.add_argument("--no-email", action="store_true")
    ap.add_argument("--always-email", action="store_true", help="email even when nothing is affected")
    ap.add_argument("--to", default=MAIL_TO)
    ap.add_argument("--max-tools", type=int, default=10, help="max tool-calling rounds (default 10)")
    args = ap.parse_args()

    inv, inv_warn = load_inventory()
    index = build_index(inv)
    end = dt.datetime.now(dt.timezone.utc)
    start = window_start(end, args.hours)
    hours = round((end - start).total_seconds() / 3600)
    log(f"window {start:%Y-%m-%d %H:%M} -> {end:%Y-%m-%d %H:%M} UTC ({hours}h)")
    with httpx.Client(timeout=120, follow_redirects=True, headers={"User-Agent": "cvewatch-agent/1.0"}) as client:
        cves = fetch_nvd(client, start, end)
        kev_all = client.get(KEV, headers={"User-Agent": "curl/7.76.1"}).json()["vulnerabilities"]
    since = (dt.date.today() - dt.timedelta(days=max(2, hours // 24 + 1))).isoformat()
    kev = [v for v in kev_all if v.get("dateAdded", "") >= since]
    agent = Agent("cvewatch-agent")
    cands, stats = match(cves, kev, index, inv, agent)
    log(f"{len(cves)} new CVEs, {len(kev)} KEV additions -> {stats['cves_matched']} matched "
        f"{len(cands)} lab products: {', '.join(g['product'] for g in cands)} "
        f"({stats['llm_matches']} CVEs matched via model-resolved names)")

    if cands:
        hosttools._INV.update(inv)
        schemas, handlers = hosttools.toolset("package_version", "advisories_for_cve", "nvd_cve", "kev_lookup",
                                              "list_security_updates")
        result = agent.run_tools(SYSTEM, "Candidate groups:\n" + json.dumps(cands, indent=1), schemas, handlers,
                                 max_rounds=args.max_tools)
    else:
        result = {"summary": "No newly published CVE matched software running in the lab.", "findings": []}
    hits = [f for f in result.get("findings", []) if f.get("verdict") in ("affected", "possibly")]
    log(f"{len(hits)} affected/possibly, {len(result.get('findings', [])) - len(hits)} not affected")

    footer = agent.footer(f"inventory {inv['collected_at']}" + (f" ({inv_warn})" if inv_warn else ""))
    body = render(result, cands, stats, hours, len(cves), len(kev), footer)
    save_report("cvewatch", body, {"result": result, "groups": cands, "stats": stats})
    if not args.no_email and (hits or args.always_email):
        worst = next((f for f in hits if f.get("verdict") == "affected"), hits[0] if hits else None)
        subject = (f"CVE watch: {len(hits)} may affect the lab" + (f" ({worst.get('product', '')})" if worst else "")
                   if hits else "CVE watch: nothing affects the lab today")
        send_mail(subject, body, args.to)
    elif not args.no_email:
        log("nothing affects the lab; no email (use --always-email to send anyway)")
    if not args.no_email:  # only once the report has gone out, so a failed or test run leaves no gap
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps({"window_end": end.isoformat()}))


if __name__ == "__main__":
    main()
