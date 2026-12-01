# Milestone 2

New features:
- Update the monitor to keep track of state: Let users map names and permissions to known devices and persist that information across multiple sessions.

-----

To-Do List:
1. Add "state-file" argument to `main.py`
2. Create command to let an admin update the state (`devices.py`)
3. Update `monitor.py` to also monitor device state changes
4. Update `registry.py` to use new features
5. Add a `store.py` that manages persistence and writes to JSON
6. Add tests