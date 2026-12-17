"""The `latchkey` command (README: The admin's command)."""

import argparse
import logging
import sys
import time

from latchkey.config import BadSettings, db_path, from_env


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="latchkey", description="Device passwords for a contacts server.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="run the page and the password check")
    commands.add_parser("people", help="who there is, their devices, and whose access is off")
    for name, text in {
        "revoke": "end all of someone's device passwords",
        "release": "let a new account take over a username, contacts included",
    }.items():
        commands.add_parser(name, help=text).add_argument("name", type=str.lower)
    args = parser.parse_args(argv)

    if args.command == "serve":
        from latchkey.app import serve

        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
        logging.getLogger("httpx2").setLevel(logging.WARNING)
        try:
            serve(from_env())
        except BadSettings as error:
            print(error, file=sys.stderr)
            return 2
        return 0

    from latchkey.store import Store

    store = Store(db_path())
    if args.command == "people":
        for person, count in store.people():
            off = "" if person.active else "\taccess off"
            print(f"{person.username}\t{count} device{'' if count == 1 else 's'}{off}")
        if at := store.last_sync():
            print(f"The identity provider last synced {(int(time.time()) - at) // 60} minutes ago.")
        return 0
    if args.command == "revoke":
        gone = store.revoke(args.name)
        if gone is None:
            print(f"There is no {args.name}.", file=sys.stderr)
            return 1
        print(f"Ended {len(gone)} device password{'' if len(gone) == 1 else 's'} for {args.name}.", *gone, sep="\n  ")
        print("If they can still sign in to the identity provider, they can make new ones.")
        return 0
    if not store.release(args.name):
        print(f"There is no {args.name}.", file=sys.stderr)
        return 1
    print(f"{args.name} is free. The next account to sign in with that name gets its contacts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
