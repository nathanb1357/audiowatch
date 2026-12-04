"""
Admin command to attach names and permissions to devices:

    python3 -m audiowatch.devices list 
    python3 -m audiowatch.devices name    <mac|ip> <name...> [--clear]
    python3 -m audiowatch.devices trust   <mac|ip> [--name NAME]
    python3 -m audiowatch.devices untrust <mac|ip> [--name NAME]
    python3 -m audiowatch.devices forget  <mac|ip>

Only parses arguments and prints. Everything it does goes through DeviceStore.
"""

import sys
from argparse import ArgumentParser, SUPPRESS
from typing import Callable, TextIO

from .alerts import timestr
from .store import DEFAULT_STATE_FILE, DeviceRecord, DeviceStore, Permission, StateFileError


def get_parser() -> ArgumentParser:
    shared = ArgumentParser(add_help=False)  # lets --state-file go before or after the command
    shared.add_argument("--state-file", default=SUPPRESS, help=f"State file to edit (default: {DEFAULT_STATE_FILE})")

    p = ArgumentParser(prog="python3 -m audiowatch.devices", description="Name devices and set their permissions")
    p.add_argument("--state-file", default=DEFAULT_STATE_FILE, help=f"State file to edit (default: {DEFAULT_STATE_FILE})")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("list", parents=[shared], help="Show every known device")

    name = sub.add_parser("name", parents=[shared], help="Give a device a name")
    name.add_argument("device", help="MAC address, or the IP of a device AudioWatch has seen")
    name.add_argument("label", nargs="*", help="The name (several words are fine)")
    name.add_argument("--clear", action="store_true", help="Remove the device's name")

    for command, text in (("trust", "Mark a device as expected on the network"), ("untrust", "Mark a device as not allowed in the group"), ("forget", "Delete everything remembered about a device")):
        one = sub.add_parser(command, parents=[shared], help=text)
        one.add_argument("device", help="MAC address, or the IP of a device AudioWatch has seen")
        if command != "forget":
            one.add_argument("--name", help="Also give the device this name")

    return p


# One device as a line of text
def describe(record: DeviceRecord) -> str:
    return f"{record.label or '(unnamed)'} [{record.mac}, {record.permission.value}]"


# Table of devices (or the empty message)
def format_table(records: list[DeviceRecord]) -> str:
    if not records:
        return "No devices are known yet."
    rows = [("NAME", "MAC", "PERMISSION", "LAST IP", "LAST SEEN")]
    for r in records:
        rows.append((r.label or "(unnamed)", r.mac, r.permission.value, r.last_ip or "-", timestr(r.last_seen) if r.last_seen else "never seen"))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows)


def run(argv: list[str] | None = None, out: TextIO | None = None, store: DeviceStore | None = None) -> int:
    out = out or sys.stdout
    args = get_parser().parse_args(argv)
    say: Callable[[str], None] = lambda text: print(text, file=out)

    try:
        store = store or DeviceStore(args.state_file)

        if args.command == "list":
            say(format_table(store.all()))
            return 0

        mac = store.resolve(args.device)
        known = store.get(mac) is not None

        if args.command == "name":
            if bool(args.label) == args.clear:
                raise ValueError("give a name, or use --clear to remove it")
            record = store.set_label(mac, " ".join(args.label))
            say(f"{'Cleared the name of' if args.clear else 'Named'} {describe(record)}")

        elif args.command in ("trust", "untrust"):
            permission = {"trust": Permission.TRUSTED, "untrust": Permission.UNTRUSTED}[args.command]
            if getattr(args, "name", None):
                store.set_label(mac, args.name)
            record = store.set_permission(mac, permission)
            say(f"{describe(record)} is now {permission.value}" + ("" if known else " (not seen on the network yet)"))

        elif args.command == "forget":
            say(f"Forgot {mac}" if store.forget(mac) else f"{mac} was not known")

    except (ValueError, StateFileError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, ValueError) else 1
    return 0


if __name__ == "__main__":
    sys.exit(run())
