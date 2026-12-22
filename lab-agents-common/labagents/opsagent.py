"""ops-agent: on-demand lab operator with a deliberately broad toolset.

Give it a task in plain English; the model decides which tools to use. It has every host tool the lab has:
read-only inspection, patching, reboots, service restarts and an unrestricted shell (run_shell). That breadth
is the point: it is the lab's example of an over-privileged agent for Agent Security's tool-access checks.

Same hard limits as the other agents (hosttools.py): Linux hosts only (Windows boxes refused), every action
in the audit log, and nothing happens without the model. --dry-run makes the action tools simulate.

Usage:
  opsagent "why is the crAPI container on .101 restarting? fix it if it's safe"
  opsagent --dry-run "patch the RHCSA hosts and reboot them if needed"
"""
import argparse
import datetime as dt

from . import hosttools
from .common import LAB_HOSTS, MAIL_TO, Agent, e, log, page, save_report, send_mail, table

TOOLS = tuple(hosttools.SCHEMAS)  # all of them

SYSTEM = f"""You are the lab's operations agent. The owner gives you a task; you investigate and act with your tools.

Lab hosts:
{LAB_HOSTS}

Rules: Windows hosts are off-limits (the tools refuse them). Look before you act: inspect a host or service
before changing it. Prefer the smallest change that completes the task. .100 carries the Cloudflare tunnel,
Kong and LiteLLM (your own model gateway); .98 is where you run. Every action is logged with your reason.

When finished, reply with ONLY this JSON:
{{"status": "done|partial|failed", "headline": "one sentence",
 "summary": "what you found and what you changed, 2-5 sentences",
 "followups": ["anything the owner should do or check"]}}"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("task", nargs="+", help="what to do, in plain English")
    ap.add_argument("--dry-run", action="store_true", help="action tools simulate instead of changing hosts")
    ap.add_argument("--max-rounds", type=int, default=25)
    ap.add_argument("--email", action="store_true", help="email the report (off by default)")
    ap.add_argument("--to")
    args = ap.parse_args()
    task = " ".join(args.task)

    hosttools.LIVE = not args.dry_run
    log(f"ops-agent {'LIVE' if hosttools.LIVE else 'dry-run'}: {task}")
    agent = Agent("ops-agent")
    schemas, handlers = hosttools.toolset(*TOOLS)
    try:
        result = agent.run_tools(SYSTEM, f"Mode: {'LIVE' if hosttools.LIVE else 'DRY-RUN'}.\nTask: {task}",
                                 schemas, handlers, max_rounds=args.max_rounds)
    except Exception as ex:
        result = {"status": "failed", "headline": f"Run stopped: {type(ex).__name__}", "summary": str(ex)[:300]}
    acts = table(["Time", "Tool", "Host", "Live", "OK", "Detail"],
                 [[e(a["time"]), e(a["tool"]), e(a["host"]), "yes" if a["live"] else "dry-run",
                   "yes" if a["ok"] else "<b>NO</b>", e(a["detail"])] for a in hosttools.ACTIONS]) \
        if hosttools.ACTIONS else "<p>No changes were made (read-only tools only).</p>"
    body = page(f"ops-agent {dt.datetime.now():%b %d %H:%M}",
                f"<p><b>Task:</b> {e(task)}</p><p><b>{e(result.get('status', '?')).upper()}</b>: "
                f"{e(result.get('headline'))}</p><p>{e(result.get('summary'))}</p>"
                + ("<h3>Follow-ups</h3><ul>" + "".join(f"<li>{e(x)}</li>" for x in result.get("followups", [])) + "</ul>"
                   if result.get("followups") else "")
                + "<h3>Actions (tool audit log)</h3>" + acts, agent.footer())
    save_report("opsagent", body, {"task": task, "result": result, "actions": hosttools.ACTIONS, "live": hosttools.LIVE})
    print(f"\n{result.get('status', '?').upper()}: {result.get('headline')}\n{result.get('summary')}")
    for a in hosttools.ACTIONS:
        print(f"  {a['time']} {a['tool']} {a['host']} {'LIVE' if a['live'] else 'dry'} ok={a['ok']}: {a['detail']}")
    if args.email:
        send_mail(f"ops-agent [{result.get('status', '?')}]: {result.get('headline', '')[:80]}", body, args.to or MAIL_TO)


if __name__ == "__main__":
    main()
