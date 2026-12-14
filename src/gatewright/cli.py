"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from gatewright.api.app import create_stdlib_server
from gatewright.audit import audit
from gatewright.models import SEVERITIES
from gatewright.ownership.gate import OwnershipError, OwnershipGate
from gatewright.ownership.scope import ScopeArtifact, save_scope
from gatewright.scanners import SCANNERS


def _print_summary(meta: dict, outdir: Path) -> None:
    print(f"task       {meta.get('task_id')}")
    print(f"target     {meta['target']} ({meta.get('mode', 'repo')})")
    print(f"workdir    {meta['workdir']} ({'kept' if meta['kept'] else 'removed'})")
    if meta["kept"]:
        print("warning    raw scanner reports are still on disk and may contain live")
        print("           credentials from the target, delete the workdir when done")
    if meta["error"]:
        print(f"error      {meta['error']}")
    print()
    print("tools")
    for tool in meta["tools"]:
        if tool["skipped"]:
            print(f"  {tool['name']:<12} skipped   {tool['skipped']}")
            continue
        version = tool["version"] or "version unknown"
        print(
            f"  {tool['name']:<12} exit {tool['exit_code']}"
            f"  {tool['duration_s']:>7}s  {version}"
        )
    print()
    confirmed = meta.get("confirmed_counts") or {}
    joined_conf = ", ".join(
        f"{name}={confirmed.get(name, 0)}" for name in SEVERITIES if confirmed.get(name)
    )
    print(f"confirmed  {joined_conf or 'none'} (total={meta.get('confirmed_total', 0)})")
    print(f"appendix   {meta.get('appendix_total', 0)} unconfirmed/rejected")
    print(f"total      {meta['total']}")
    print()
    for name in ("report.html", "gatewright.sarif", "findings.json", "audit.json", "graph.json"):
        print(f"  {outdir / name}")


def _cmd_audit(args: argparse.Namespace) -> int:
    only = tuple(name.strip() for name in args.only.split(",") if name.strip())
    unknown = [name for name in only if name not in {s.name for s in SCANNERS}]
    if unknown:
        print(f"unknown scanner(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    scope: ScopeArtifact | None = None
    if args.scope:
        scope = ScopeArtifact.from_json(Path(args.scope).read_text(encoding="utf-8"))

    outdir = Path(args.out)
    meta = audit(
        args.target,
        outdir,
        only=only,
        keep=args.keep,
        mode=args.mode,
        scope=scope,
        db_url=args.db,
    )
    _print_summary(meta, outdir)
    return 1 if meta["error"] else 0


def _cmd_scope(args: argparse.Namespace) -> int:
    gate = OwnershipGate()
    if args.scope_cmd == "challenge":
        ch = gate.create_challenge(args.url)
        print(f"domain     {ch.domain}")
        print(f"token      {ch.token}")
        print(f"dns_txt    {ch.dns_record_name} TXT \"{ch.token}\"")
        print(f"well_known {ch.well_known_path} -> {ch.token}")
        print(f'meta_tag   <meta name="{ch.meta_tag_name}" content="{ch.token}">')
        return 0
    if args.scope_cmd == "verify":
        try:
            artifact = gate.verify_url_target(
                task_id=args.task_id,
                target_url=args.url,
                method=args.method,
                expected_token=args.token,
                excluded_paths=args.exclude,
                rate_limit_rps=args.rate_limit,
                deep_opt_in=args.deep,
            )
        except OwnershipError as exc:
            print(f"ownership verification failed: {exc}", file=sys.stderr)
            return 1
        out_path = save_scope(artifact, Path(args.out))
        print(f"verified scope written to {out_path}")
        return 0
    return 2


def _cmd_serve(args: argparse.Namespace) -> int:
    server, _service, close_all = create_stdlib_server(
        args.db, host=args.host, port=args.port
    )
    print(f"Gatewright console & API listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        close_all()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gatewright",
        description="Gatewright security auditor with ownership gate, dual graphs, and evidence gate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("audit", help="audit a git repository or verified URL")
    run.add_argument("target", help="https URL or local path")
    run.add_argument("--mode", choices=("repo", "url"), default="repo", help="audit mode")
    run.add_argument("--scope", default=None, help="path to signed scope.json (required for url mode)")
    run.add_argument("--out", default="gatewright-out", help="output directory")
    run.add_argument("--db", default=None, help="SQLite path or postgresql:// DSN")
    run.add_argument(
        "--only",
        default="",
        help=f"comma separated subset of: {', '.join(s.name for s in SCANNERS)}",
    )
    run.add_argument(
        "--keep",
        action="store_true",
        help="keep the sandbox workdir instead of deleting it",
    )

    scope_p = sub.add_parser("scope", help="ownership gate challenges and signed scope files")
    scope_sub = scope_p.add_subparsers(dest="scope_cmd", required=True)
    ch_p = scope_sub.add_parser("challenge", help="generate a one-time ownership verification token")
    ch_p.add_argument("url", help="target base URL")

    ver_p = scope_sub.add_parser("verify", help="verify ownership and emit signed scope.json")
    ver_p.add_argument("url", help="target base URL")
    ver_p.add_argument("--method", choices=("dns_txt", "well_known", "meta_tag"), required=True)
    ver_p.add_argument("--token", required=True, help="challenge token")
    ver_p.add_argument("--task-id", default="task_manual", help="bound task ID")
    ver_p.add_argument("--exclude", action="append", default=[], help="excluded path prefix")
    ver_p.add_argument("--rate-limit", type=float, default=2.0, help="max requests per second")
    ver_p.add_argument("--deep", action="store_true", help="opt into non-GET safe probes")
    ver_p.add_argument("--out", default="scope.json", help="output scope file")

    srv = sub.add_parser("serve", help="run API + live agent tree console")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8080)
    srv.add_argument("--db", default="gatewright-out/gatewright.db")

    args = parser.parse_args(argv)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "scope":
        return _cmd_scope(args)
    if args.command == "serve":
        return _cmd_serve(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
