"""Does everything that python-secretstorage can, for src/network/relay/tests/programs.rs.

    python3 -I -c "$(< storage.py)" dh|plain
    python3 -I -c "$(< storage.py)" store|store-locked
    python3 -I -c "$(< storage.py)" read SERVICE

The second only stores one secret, after an unlock as the library wants it, or without one. The third unlocks an
item, waits for a line, and then reads it.

The session bus has to be the test's own. Each step that needs an approval waits for it.
"""

import sys

import secretstorage
from secretstorage import collection as collections
from secretstorage import item as items
from secretstorage import util

if sys.argv[1] == "plain":
    # The library only uses it if the service does not have the other one.
    real_call = util.DBusAddressWrapper.call

    def call(self, method, signature, *body):
        if method == "OpenSession":
            body = (util.ALGORITHM_PLAIN, ("s", ""))
        return real_call(self, method, signature, *body)

    def open_session(connection):
        session = util.Session()
        service = util.DBusAddressWrapper(util.SS_PATH, util.SERVICE_IFACE, connection)
        _, session.object_path = service.call("OpenSession", "sv")
        session.encrypted = False
        return session

    util.DBusAddressWrapper.call = call
    util.open_session = collections.open_session = items.open_session = open_session


def unlocked(thing):
    """One approval is good for one use."""
    dismissed = thing.unlock()
    assert not dismissed
    assert not thing.is_locked()
    return thing


connection = secretstorage.dbus_init()
default = secretstorage.get_default_collection(connection)
if sys.argv[1] == "read":
    [found] = secretstorage.search_items(connection, {"service": sys.argv[2]})
    assert not found.unlock()
    print("unlocked", flush=True)
    sys.stdin.readline()
    print(found.get_secret())
    sys.exit()
if sys.argv[1].startswith("store"):
    if sys.argv[1] == "store":
        default.unlock()
    else:
        default.ensure_not_locked = lambda: None
    default.create_item("New", {"service": "new"}, b"the value")
    print("stored")
    sys.exit()
assert default.get_label() == "Default"
assert default.is_locked()

own = secretstorage.create_collection(connection, "Mine")
assert own.get_label() == "Mine"
attributes = {"application": "test", "name": "ünï"}
created = unlocked(own).create_item("A label", attributes, b"\x00first\xff", replace=True)
assert created.is_locked()
[found] = own.search_items(attributes)
assert found == created and found.get_label() == "A label"
assert found.get_attributes() == attributes
assert found.get_created() > 0
assert unlocked(found).get_secret() == b"\x00first\xff"

again = unlocked(own).create_item("A label", attributes, b"second", replace=True)
assert again == found
unlocked(found).set_secret(b"third" * 1000)
assert unlocked(found).get_secret() == b"third" * 1000

unlocked(found)
found.set_label("Another label")
assert found.get_label() == "Another label"
unlocked(found)
found.set_attributes({"application": "other"})
assert list(own.search_items(attributes)) == []
unlocked(found).delete()
assert list(own.get_all_items()) == []

unlocked(own).set_label("Still mine")
assert own.get_label() == "Still mine"
unlocked(own).delete()
assert len(list(secretstorage.get_all_collections(connection))) == 2
print("done")
