from __future__ import annotations

import argparse
import json

from .journal import Journal
from .quarantine import Quarantine
from .reputation import Reputation


def main():
    parser = argparse.ArgumentParser(description="List, restore or delete quarantined files.")
    parser.add_argument("action", choices=("list", "restore", "delete", "journal", "verify"))
    parser.add_argument("id", nargs="?")
    parser.add_argument("--keep-blocking", action="store_true", help="restore without allowing the file in future")
    parser.add_argument("--to", help="restore to a different path")
    args = parser.parse_args()
    journal = Journal()
    quarantine = Quarantine(journal=journal, reputation=Reputation())
    if args.action in ("restore", "delete") and not args.id:
        parser.error("give the quarantine ID")
    if args.action == "list":
        for item in quarantine.list(include_closed=True):
            reasons = item["verdict"].get("signatures") or [r["indicator"] for r in item["verdict"].get("reasons", [])]
            print(json.dumps(dict(id=item["id"], status=item["status"], path=item["path"], reasons=reasons[:5])))
    elif args.action == "restore":
        print(quarantine.restore(args.id, args.to, allow=not args.keep_blocking))
    elif args.action == "delete":
        quarantine.delete(args.id)
    elif args.action == "journal":
        for entry in reversed(journal.entries(200)):
            print(json.dumps(entry))
    else:
        result = journal.verify()
        print(json.dumps(result))
        raise SystemExit(0 if result["valid"] else 1)
