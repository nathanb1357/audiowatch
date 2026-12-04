""" AudioWatch Monitor

Runs on the admin device (same as controller) and is forwarded the group's IGMP messages
by a controlled switch.
"""

from argparse import ArgumentParser, Namespace

from .registry import Registry
from .alerts import ConsoleLogger, JsonLogger
from .monitor import Monitor
from .capture import open_source
from .store import DeviceStore, StateFileError, DEFAULT_STATE_FILE


STREAM_NAME = "PAES67"  # Name of SDP Stream


# Define and return the program's parsed arguments
def get_args() -> Namespace:
    p = ArgumentParser(description="AudioWatch: A generic monitoring system for AES67 networks")
    p.add_argument("--group",       type=str,   help="Multicast group the controller sends to", required=True)
    p.add_argument("--capture",     type=str,   help="NIC to sniff IGMP on (eth0, all, etc.)")
    p.add_argument("--log-file",    type=str,   help="Log file to append every alert as a JSON line")
    p.add_argument("--pcap",        type=str,   help="PCAP file to replay instead of sniffing live")
    p.add_argument("--state-file",  type=str,   help="JSON file that remembers device names/permissions between sessions", default=DEFAULT_STATE_FILE)
    p.add_argument("--no-state",    action="store_true", help="Don't remember devices (every session starts blank)")
    p.add_argument("-v", "--verbose", action="store_true", help="Print every IGMP message seen")
    return p.parse_args()


# Verify that the supplied args are valid
def verify_args(args: Namespace) -> None:
    if not args.group.startswith(tuple(f"{n}." for n in range(224, 240))):
        raise SystemExit(f"ERROR: --group {args.group} is not an IPv4 multicast address")


def main() -> None:
    args = get_args()
    verify_args(args)

    # Open the device store (a corrupt file stops the monitor)
    try:
        store = None if args.no_state else DeviceStore(args.state_file)
    except StateFileError as exc:
        raise SystemExit(f"ERROR: {exc}\n(fix or move the file, or run with --no-state)")

    registry = Registry(args.group, STREAM_NAME, store=store)
    subscribers = [ConsoleLogger()]
    logfile = JsonLogger(args.log_file) if args.log_file else None
    if logfile:
        subscribers.append(logfile)
    capture = None if args.capture in (None, "all") else args.capture
    try:
        source = open_source(capture, args.pcap)
    except (OSError, ImportError, ValueError) as exc:
        raise SystemExit(f"ERROR: cannot start capture: {exc}")

    # Initialize AudioWatch monitor
    monitor = Monitor(source, registry, subscribers, args.verbose)
    print(f"AudioWatch currently watching : {args.group} '{STREAM_NAME}'")
    if store:
        print(f"Device state                  : {args.state_file} ({len(store.records)} known device(s))")
    print("Monitoring... Ctrl-C to stop.\n")

    try:
        monitor.run()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as e:
        print(f"Capture stopped: {e}")
    finally:
        source.close()
        if logfile:
            logfile.close()
    print(monitor.summary())

if __name__ == "__main__":
    main()
