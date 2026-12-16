"""Operator CLI: tool pins, audit verification, agent tokens.

python -m gateway.cli pins sync            # record live upstream definitions as pending
python -m gateway.cli pins list
python -m gateway.cli pins approve TOOL HASH
python -m gateway.cli pins approve-pending # approve every pending definition (bootstrap)
python -m gateway.cli audit verify
python -m gateway.cli token new
"""

from __future__ import annotations

import argparse
import os
import sys

import anyio

from core.audit import verify_chain
from core.config import load_config
from core.identity import hash_token, new_token
from core.pinning import PinRegistry
from core.repository import Repository
from gateway.proxy import Upstreams


async def _sync(config_path: str, repo: Repository) -> None:
    config = load_config(config_path)
    servers = dict(config.servers)
    for name in servers:
        env = os.environ.get(f"UPSTREAM_{name.upper()}_URL")
        if env:
            servers[name] = env
    pins = PinRegistry(repo)
    async with Upstreams(servers) as upstreams:
        for server in servers:
            for definition in await upstreams.definitions(server):
                meta = config.tools.get(definition["name"])
                if meta is None or meta.server != server:
                    print(f"skip   {server}:{definition['name']} (not in registry for this server)")
                    continue
                print(f"{pins.check(definition).value:16} {server}:{definition['name']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentwarden")
    parser.add_argument("--db", default=os.environ.get("AGENTWARDEN_DB", "data/agentwarden.db"))
    parser.add_argument(
        "--config", default=os.environ.get("AGENTWARDEN_CONFIG", "config/gateway.toml")
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    pins = sub.add_parser("pins").add_subparsers(dest="action", required=True)
    pins.add_parser("sync")
    pins.add_parser("list")
    approve = pins.add_parser("approve")
    approve.add_argument("tool")
    approve.add_argument("hash")
    pins.add_parser("approve-pending")
    sub.add_parser("audit").add_subparsers(dest="action", required=True).add_parser("verify")
    sub.add_parser("token").add_subparsers(dest="action", required=True).add_parser("new")
    args = parser.parse_args(argv)

    if args.cmd == "token":
        token = new_token()
        print(f"token (give to the agent, store nowhere else): {token}")
        print(f"sha256 (put in config [agents]):              {hash_token(token)}")
        return 0

    os.makedirs(os.path.dirname(args.db) or ".", exist_ok=True)
    repo = Repository(args.db)
    if args.cmd == "audit":
        report = verify_chain(repo.iter_audit())
        if report.ok:
            print(f"OK: {report.checked} events, head hash {report.head_hash}")
            return 0
        print(
            f"BROKEN at seq {report.first_bad_seq}: {report.problem} "
            f"({report.checked} events verified before it)"
        )
        return 1

    if args.action == "sync":
        anyio.run(_sync, args.config, repo)
    elif args.action == "list":
        for pin in repo.list_pins():
            print(f"{pin.status:9} {pin.tool:16} {pin.hash}")
    elif args.action == "approve":
        if not repo.approve_pin(args.tool, args.hash):
            print("no such pending definition", file=sys.stderr)
            return 1
        print(f"approved {args.tool} {args.hash}")
    elif args.action == "approve-pending":
        for pin in repo.list_pins("pending"):
            repo.approve_pin(pin.tool, pin.hash)
            print(f"approved {pin.tool} {pin.hash}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
