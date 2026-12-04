"""
Tracks which devices are members of the PAES67 multicast group:

With a DeviceStore the registry also remembers devices between sessions: every device
that joins is recorded by MAC address, and its admin-given name and permission are
attached to every event it produces.
"""


from dataclasses import dataclass

from .capture import IgmpPacket
from .events import Event, EventType
from .igmp import Action, IgmpMessage, Membership
from .store import DeviceStore, Permission

# Default seconds before a member times out (IGMP default)
DEFAULT_MEMBER_TIMEOUT = 260.0


# Represents a device on the network (may or may not be member)
@dataclass(slots=True)
class Device:
    key: str  # unique key (ip address or mac)
    ip: str
    mac: str
    first_seen: float
    last_seen: float
    vlan: int | None = None
    interface: str = ""
    # Names and permissions are not kept here

# Represents a device in the multicast group
@dataclass(slots=True)
class Member:
    device: Device
    version: int  # igmp version
    joined_at: float
    last_seen: float
    reports: int = 1
    detail: str = ""
    sources: tuple[str, ...] = ()


# Membership table for the controller's multicast group
class Registry:
    def __init__(self, group: str, stream: str = "", member_timeout: float = DEFAULT_MEMBER_TIMEOUT,
                 store: DeviceStore | None = None) -> None:
        self.group = group
        self.stream = stream
        self.member_timeout = member_timeout
        self.store = store
        self._announced: dict[str, tuple[str, Permission]] = {}  # member mac -> (name, permission) last reported
        self.devices: dict[str, Device] = {}    # key -> device
        self.members: dict[str, Member] = {}    # key -> member
        self.queriers: dict[str, int] = {}      # querier ip -> igmp version

    # Handle decoded IGMP message to update membership
    def handle(self, packet: IgmpPacket, message: IgmpMessage) -> list[Event]:
        events: list[Event] = []
        for m in message.memberships:
            if m.group == self.group:
                events.extend(self._apply_update(packet, m))
        return events

    # Keep track of who is querying (True if changed)
    def note_query(self, packet: IgmpPacket, version: int) -> bool:
        changed = self.queriers.get(packet.src_ip) != version
        self.queriers[packet.src_ip] = version
        return changed

    # Remove members who have timed out
    def expire(self, now: float) -> list[Event]:
        events: list[Event] = []
        # With no queriers on the network, don't time out devices
        if not self.queriers:
            return events
        for key, member in list(self.members.items()):
            if now - member.last_seen > self.member_timeout:
                del self.members[key]
                self._announced.pop(member.device.mac, None)
                events.append(self._event(EventType.EXPIRED, now, member, False, note=f"timeout after {now - member.last_seen:.0f}s"))
        return events

    # Notice names/permissions that an admin changed (in another terminal) for devices that are
    # in the group right now. Cheap enough to call on every packet and idle tick.
    def sync_store(self, now: float) -> list[Event]:
        events: list[Event] = []
        if self.store is None:
            return events
        self.store.poll()
        for member in self.members.values():
            mac = member.device.mac
            before, after = self._announced.get(mac, ("", Permission.UNKNOWN)), self.state(mac)
            if before == after:
                continue
            self._announced[mac] = after
            changes = []
            if before[0] != after[0]:
                changes.append(f"name '{before[0]}' -> '{after[0]}'" if before[0] else f"named '{after[0]}'")
            if before[1] != after[1]:
                changes.append(f"permission {before[1].value} -> {after[1].value}")
            events.append(self._event(EventType.DEVICE_UPDATED, now, member, False, note=", ".join(changes)))
        return events

    # What the store says about a device: (name, permission). Unknown devices are unnamed and UNKNOWN.
    def state(self, mac: str) -> tuple[str, Permission]:
        record = self.store.get(mac) if self.store else None
        return (record.label, record.permission) if record else ("", Permission.UNKNOWN)

    # Problems the store ran into (unreadable or unwritable state file) since the last call
    def take_warnings(self) -> list[str]:
        return self.store.take_warnings() if self.store else []

    # Update the membership from one IGMP statetement
    def _apply_update(self, packet: IgmpPacket, m: Membership) -> list[Event]:
        now = packet.timestamp
        events: list[Event] = []
        key = packet.src_ip if packet.src_ip != "0.0.0.0" else packet.src_mac
        device, new_device = self._manage_device(key, packet, events)
        if self.store is not None and (m.action is Action.JOIN or key in self.members):
            # Only devices that join (or are already in the group) are remembered.
            _, new_device = self.store.observe(packet.src_mac, packet.src_ip, now)

        # IGMPv2/v1 report suppression (reports all members, so no need to check seperately)
        if m.action is Action.JOIN and m.version < 3:
            for other in self.members.values():
                if other.version < 3:
                    other.last_seen = now

        # Actually apply the update (JOIN, LEAVE, REFRESH)
        member = self.members.get(key)
        if m.action is Action.JOIN:
            if member is None:
                member = Member(device, m.version, now, now, 1, m.detail, m.sources)
                self.members[key] = member
                self._announced[device.mac] = self.state(device.mac)
                events.append(self._event(EventType.JOIN, now, member, new_device))
            else:
                member.last_seen = now
                member.reports += 1
                member.version, member.detail, member.sources = m.version, m.detail, m.sources
        
        elif m.action is Action.LEAVE:
            if member is not None:
                del self.members[key]
                self._announced.pop(device.mac, None)
                member.detail = m.detail
                events.append(self._event(EventType.LEAVE, now, member, False))
        
        elif member is not None:  # REFRESH
            member.last_seen = now
            member.reports += 1
        return events

    # Manages device objects to keep them up-to-date
    def _manage_device(self, key: str, packet: IgmpPacket, events: list[Event]) -> tuple[Device, bool]:
        device = self.devices.get(key)
        if device is None:
            device = Device(key, packet.src_ip, packet.src_mac, packet.timestamp, packet.timestamp, packet.vlan, packet.interface)
            self.devices[key] = device
            return device, True
        if device.mac != packet.src_mac and packet.src_ip != "0.0.0.0":
            previous, device.mac = device.mac, packet.src_mac
            ghost = Member(device, 0, packet.timestamp, packet.timestamp, 0, "mac change")
            events.append(self._event(EventType.MAC_CHANGED, packet.timestamp, ghost, False, note=f"mac changed from {previous}"))
        device.last_seen = packet.timestamp
        device.vlan = packet.vlan
        device.interface = packet.interface
        return device, False

    # When a device was first seen: the store remembers this from earlier sessions
    def _first_seen(self, device: Device) -> float:
        record = self.store.get(device.mac) if self.store else None
        if record is not None and record.first_seen is not None:
            return min(device.first_seen, record.first_seen)
        return device.first_seen

    # Creates event object from current membership and device info
    def _event(self, evtype: EventType, now: float, member: Member, new: bool, note: str = "") -> Event:
        d = member.device
        label, permission = self.state(d.mac)
        return Event(
            evtype, time=now, group=self.group, stream=self.stream,
            ip=d.ip, mac=d.mac, vlan=d.vlan, interface=d.interface,
            igmp=member.detail, new_device=new, first_seen=self._first_seen(d),
            joined_at=member.joined_at, reports=member.reports,
            members=len(self.members), note=note,
            label=label, permission=permission.value,
        )
