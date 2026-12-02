"""ABAC data access layer CLI.

  python main.py demo                                 run 18 scenarios and verify each outcome
  python main.py query --user alice --table customers [--action export] [--network external]
  python main.py audit [--user alice] [--decision deny] [--limit 10] [--json]
  python main.py personas | policies
"""
import argparse
import json
from datetime import datetime

from abac.audit import read_audit_log
from abac.bootstrap import DATA_DIR, build_layer
from abac.data_layer import AccessResult
from abac.policy import load_policies
from abac.scenarios import SCENARIOS


# ------------------------------------------------------------------ formatting
def format_rows(rows: list[dict], columns: tuple[str, ...], indent: str = "       ") -> str:
    if not rows:
        return f"{indent}(no rows)"
    widths = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in columns}
    lines = [indent + "  ".join(c.ljust(widths[c]) for c in columns)]
    lines.append(indent + "  ".join("-" * widths[c] for c in columns))
    lines += [indent + "  ".join(str(r[c]).ljust(widths[c]) for c in columns) for r in rows]
    return "\n".join(lines)


def describe(result: AccessResult) -> str:
    d, ob = result.decision, result.decision.obligations
    if not d.permitted:
        return f"DENY    {d.reason}"
    filters = ", ".join(f"{c}={v}" for c, v in ob.row_filters) or "none"
    masked = ", ".join(result.masked_columns) or "none"
    return (f"PERMIT  rows={len(result.rows)}  row-filter: {filters}  masked: {masked}  "
            f"[{', '.join(d.matched_policies)}]")


def env_text(env: dict) -> str:
    managed = "managed" if env.get("device_managed") else "unmanaged"
    return f"{env.get('network')}, {env.get('hour'):02d}:00, {managed}"


# ------------------------------------------------------------------ commands
def cmd_demo(args) -> None:
    layer = build_layer(args.audit_log, "w")
    mismatches = 0
    print("ABAC demo: every request is decided from attributes, never from role names\n")
    for number, sc in enumerate(SCENARIOS, 1):
        result = layer.query(sc.user, sc.table, sc.action, environment=sc.env)
        ok = result.decision.effect.value == sc.expected
        mismatches += not ok
        print(f"{number:2}. {sc.note}")
        print(f"    {sc.user} ({layer.provider.persona(sc.user)}) {sc.action}s {sc.table}  <{env_text(sc.env)}>")
        print(f"    {describe(result)}{'' if ok else '   <-- UNEXPECTED'}")
        if sc.show_rows and result.rows:
            print(format_rows(result.rows[:3], result.columns))
        print()
    total = len(SCENARIOS)
    print(f"Result: {total - mismatches}/{total} scenarios matched the expected decision.")
    print(f"Audit log: {args.audit_log} ({total} entries). Try: python main.py audit --decision deny")
    layer.audit.close()


def cmd_query(args) -> None:
    layer = build_layer(args.audit_log)
    env = {"network": args.network, "hour": args.hour, "device_managed": not args.unmanaged}
    columns = args.columns.split(",") if args.columns else None
    result = layer.query(args.user, args.table, args.action, columns, env)
    print(f"{args.user} {args.action}s {args.table}  <{env_text(env)}>")
    print(describe(result))
    if result.decision.permitted:
        print(format_rows(result.rows, result.columns, indent="  "))
    print(f"request_id={result.request_id} (logged to {args.audit_log})")
    layer.audit.close()


def cmd_audit(args) -> None:
    entries = read_audit_log(args.audit_log, args.user, args.decision, args.limit)
    for e in entries:
        if args.json:
            print(json.dumps(e, indent=2, sort_keys=True))
            continue
        policies = ",".join(e["matched_policies"]) or "-"
        print(f"{e['ts'][11:23]} {e['decision'].upper():6} user={e['subject']['id']:<8} {e['action']:<6} "
              f"{e['resource']['name']:<18} rows={e['rows_returned']:<2} policies={policies:<8} "
              f"id={e['request_id']}  {e['reason'][:70]}")
    print(f"({len(entries)} entries)")


def cmd_personas(args) -> None:
    layer = build_layer(args.audit_log)
    for uid in layer.provider.user_ids():
        attrs = {k: v for k, v in layer.provider.subject(uid).items() if k != "id"}
        print(f"{uid:<6} {layer.provider.persona(uid)}\n       {attrs}")
    layer.audit.close()


def cmd_policies(args) -> None:
    for p in load_policies(DATA_DIR / "policies.json"):
        print(f"{p.id}  {p.effect.value.upper():6} {','.join(sorted(p.actions)):<12} {p.description}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--audit-log", default="audit.log")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo").set_defaults(func=cmd_demo)

    q = sub.add_parser("query")
    q.add_argument("--user", required=True)
    q.add_argument("--table", required=True)
    q.add_argument("--action", default="read", choices=("read", "export"))
    q.add_argument("--columns", help="comma-separated column list")
    q.add_argument("--network", default="corporate", choices=("corporate", "vpn", "external"))
    q.add_argument("--hour", type=int, default=datetime.now().hour)
    q.add_argument("--unmanaged", action="store_true", help="request comes from an unmanaged device")
    q.set_defaults(func=cmd_query)

    a = sub.add_parser("audit")
    a.add_argument("--user")
    a.add_argument("--decision", choices=("permit", "deny"))
    a.add_argument("--limit", type=int, default=20)
    a.add_argument("--json", action="store_true")
    a.set_defaults(func=cmd_audit)

    sub.add_parser("personas").set_defaults(func=cmd_personas)
    sub.add_parser("policies").set_defaults(func=cmd_policies)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
