"""patchrun-agent: the model applies today's patch plan and reboots hosts that need it.

patchwatch writes the plan; patchrun hands it to the model together with host tools (hosttools.py) and lets the
MODEL decide what to patch, in which order, and which hosts to reboot. Code enforces only:

  * LINUX ONLY. The Windows boxes (office-pc .221, GPU box .194) and any non-Linux host are refused by the tools.
  * NO MODEL, NO CHANGES. Every change happens inside a model tool call; if LiteLLM or the model is down the
    run fails before touching anything.
  * DRY-RUN BY DEFAULT. Without --approve the action tools only describe what they would do. --approve <token>
    (token derived from the latest patchwatch plan id) makes them real; patchrun-auto passes it every morning.
  * AUDIT. The report's action table comes from the tools' own log, not from the model's summary.

The agents' own host (.98) is rebooted last via `shutdown -r +5`, so the report still gets written and mailed.

Usage:
  python -m labagents.patchrun                      # dry-run: model plans, tools simulate; prints the token
  python -m labagents.patchrun --approve <token>    # live: model patches and reboots
  python -m labagents.patchrun --approve <token> --hosts 192.168.1.103,192.168.1.104
"""
import argparse
import datetime as dt
import hashlib
import json

from . import hosttools
from .common import DATA, LAB_HOSTS, MAIL_TO, Agent, e, load_inventory, log, page, save_report, send_mail, table

PATCHWATCH = DATA / "reports" / "patchwatch"
TOOLS = ("list_hosts", "host_status", "list_security_updates", "advisories_for_cve", "kev_lookup",
         "apply_security_updates", "reboot_host")

SYSTEM = f"""You are the lab's autonomous patch operator. You decide and act through your tools.

Lab hosts:
{LAB_HOSTS}

Goal for this run: bring the Linux hosts up to date on SECURITY updates following today's patch plan, then
reboot the hosts that need it so the fixes (kernels, glibc, systemd, openssl...) are actually running.
- Windows hosts are not yours to touch; the tools refuse them anyway.
- Start with list_hosts. Check a host's pending security updates before patching it, patch it, then decide
  whether it needs a reboot (host_status says REBOOT_NEEDED after a new kernel; restart-worthy libraries too).
- Order matters. Least critical first: RHCSA practice hosts (.103 .104 .105), ubuntu-1..3, idle .99, then the
  Pis, then shared services. .100 carries the Cloudflare tunnel, Kong and LiteLLM (your own model gateway):
  reboot it only after everything else, and expect a few minutes of outage. .102 runs the Noname sensor.
  .98 is where you run: patch and reboot it LAST of all; its reboot is scheduled 5 minutes out.
- Reboot one host at a time and check it came back before the next. If a host fails to patch or does not come
  back, stop rebooting anything else and report it.
- Unreachable hosts in the inventory: skip them.
- If the tools say DRY-RUN, nothing is really changing: still walk the whole plan so the owner sees what you would do.

When finished, reply with ONLY this JSON:
{{"status": "ok|attention|failed",
 "headline": "one sentence",
 "summary": "3-4 sentences on what you did and why",
 "hosts": [{{"host": "name (ip)", "result": "patched N / no updates / dry-run / skipped / failed",
            "rebooted": true, "note": "anything to follow up"}}],
 "followups": ["concrete next steps for the owner"]}}"""


def plan_token(report_id: str) -> str:
    return hashlib.sha256(f"patchrun:{report_id}".encode()).hexdigest()[:8]


def latest_patchwatch() -> tuple[str, dict]:
    try:
        files = sorted(f for f in PATCHWATCH.iterdir() if f.suffix == ".json")
    except OSError:
        files = []
    if not files:
        return "no-plan", {}
    rid = files[-1].stem
    try:
        return rid, json.loads(files[-1].read_text())
    except Exception:
        return rid, {}


def plan_brief(plan: dict) -> dict:
    """The parts of the patchwatch report the model needs (its own priorities + per-host counts)."""
    res = plan.get("result", {})
    return {"headline": res.get("headline"), "priorities": res.get("priorities", [])[:12],
            "hosts": [{k: h.get(k) for k in ("host", "os", "pending_updates", "security_advisories",
                                              "kernel_update_pending", "reboot_required", "error") if h.get(k) is not None}
                      for h in plan.get("hosts", [])]}


def render(result: dict, actions: list, live: bool, token: str, footer: str) -> str:
    status = str(result.get("status", "attention")).lower()
    color = {"ok": "#2f855a", "attention": "#b08800", "failed": "#b42318"}.get(status, "#4a5568")
    banner = (f'<p style="font-size:16px"><span style="background:{color};color:#fff;padding:2px 8px;'
              f'border-radius:4px;font-weight:600">{e(status.upper())}</span> <b>{e(result.get("headline"))}</b></p>'
              f'<p>{e(result.get("summary"))}</p>')
    mode = ('<p style="background:#fffbea;border:1px solid #f0e3a0;padding:8px 12px;border-radius:6px">'
            + ("<b>Live run</b>: the model chose and executed every action below." if live else
               f"<b>Dry-run</b>: the model planned, the tools only simulated. To run live: "
               f"<code>patchrun --approve {e(token)}</code>") + "</p>")
    fu = ("<h3>Follow-ups</h3><ul>" + "".join(f"<li>{e(x)}</li>" for x in result.get("followups", [])) + "</ul>") \
        if result.get("followups") else ""
    hosts = table(["Host", "Result", "Rebooted", "Note"],
                  [[e(h.get("host")), e(h.get("result")), "yes" if h.get("rebooted") else "no", e(h.get("note"))]
                   for h in result.get("hosts", [])])
    acts = table(["Time", "Tool", "Host", "Live", "OK", "Detail"],
                 [[e(a["time"]), e(a["tool"]), e(a["host"]), "yes" if a["live"] else "dry-run",
                   "yes" if a["ok"] else "<b>NO</b>", e(a["detail"])] for a in actions]) if actions \
        else "<p>The model took no actions.</p>"
    return page(f"Patch run {dt.datetime.now():%b %d %H:%M}",
                banner + mode + fu + "<h3>Hosts (model's account)</h3>" + hosts
                + "<h3>Actions (tool audit log)</h3>" + acts, footer)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--approve", metavar="TOKEN", help="run live (token from a dry-run); omit for dry-run")
    ap.add_argument("--hosts", help="comma-separated IPs to limit the run to")
    ap.add_argument("--max-rounds", type=int, default=90, help="max model tool rounds (default 90)")
    ap.add_argument("--no-email", action="store_true")
    ap.add_argument("--to")
    args = ap.parse_args()

    inv, inv_warn = load_inventory()
    rid, plan = latest_patchwatch()
    token = plan_token(rid)
    if args.approve and args.approve != token:
        raise SystemExit(f"approval token {args.approve!r} does not match the current plan ({rid}); "
                         f"run a dry-run to get the right token ({token}).")
    hosttools.LIVE = bool(args.approve)
    hosttools._INV.update(inv)
    if args.hosts:
        hosttools.ALLOW.update(h.strip() for h in args.hosts.split(","))
    log(f"patchrun {'LIVE' if hosttools.LIVE else 'dry-run'}; plan {rid}; token {token}"
        + (f"; hosts limited to {sorted(hosttools.ALLOW)}" if hosttools.ALLOW else ""))

    agent = Agent("patchrun-agent")
    schemas, handlers = hosttools.toolset(*TOOLS)
    user = (f"Mode: {'LIVE - your action tools change real hosts' if hosttools.LIVE else 'DRY-RUN'}.\n"
            f"Today's patch plan ({rid}):\n{json.dumps(plan_brief(plan), indent=1, default=str)}")
    try:
        result = agent.run_tools(SYSTEM, user, schemas, handlers, max_rounds=args.max_rounds)
    except Exception as ex:  # model down / gave up: report what (if anything) was done, then fail the unit
        result = {"status": "failed", "headline": f"Run stopped: {type(ex).__name__}: {str(ex)[:120]}",
                  "summary": "The model loop ended before a final answer. The action table shows everything "
                             "the tools actually did.", "hosts": [], "followups": ["check the journal for patchrun.service"]}
        log(f"model loop failed: {ex}")
    footer = agent.footer(f"plan {rid}" + (f" ({inv_warn})" if inv_warn else "")
                          + (" LIVE" if hosttools.LIVE else " dry-run") + f" · {len(hosttools.ACTIONS)} actions")
    body = render(result, hosttools.ACTIONS, hosttools.LIVE, token, footer)
    save_report("patchrun", body, {"result": result, "actions": hosttools.ACTIONS, "live": hosttools.LIVE, "plan_id": rid})
    if not args.no_email:
        send_mail(f"Patch run [{str(result.get('status', '?')).upper()}]: {result.get('headline', '')[:80]}",
                  body, args.to or MAIL_TO)
    if result.get("status") == "failed":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
