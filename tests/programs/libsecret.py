"""Stores with libsecret's own functions, for src/network/relay/tests/programs.rs.

    python3 -I -c "$(< libsecret.py)" item
    python3 -I -c "$(< libsecret.py)" stores SERVICE...

The first uses `secret_item_create_sync`, as KDE's wallet does, which takes a locked collection for the end. The
second stores one secret for each service, each in a thread of its own.

The session bus has to be the test's own.
"""

import ctypes
import sys
import threading
import time

secret = ctypes.CDLL("libsecret-1.so.0")
glib = ctypes.CDLL("libglib-2.0.so.0")
POINTER = ctypes.c_void_p
NONE = 0
LOAD_COLLECTIONS = OPEN_SESSION = 1 << 1
REPLACE = 1 << 1


class Error(ctypes.Structure):
    _fields_ = [("domain", ctypes.c_uint32), ("code", ctypes.c_int), ("message", ctypes.c_char_p)]


def function(library, name, result, *arguments):
    found = getattr(library, name)
    found.restype, found.argtypes = result, arguments
    return found


error_place = ctypes.POINTER(ctypes.POINTER(Error))
new_table = function(glib, "g_hash_table_new", POINTER, POINTER, POINTER)
insert = function(glib, "g_hash_table_insert", ctypes.c_int, POINTER, ctypes.c_char_p, ctypes.c_char_p)
get_service = function(secret, "secret_service_get_sync", POINTER, ctypes.c_int, POINTER, error_place)
get_collection = function(
    secret, "secret_collection_for_alias_sync", POINTER,
    POINTER, ctypes.c_char_p, ctypes.c_int, POINTER, error_place,
)
new_value = function(secret, "secret_value_new", POINTER, ctypes.c_char_p, ctypes.c_ssize_t, ctypes.c_char_p)
create_item = function(
    secret, "secret_item_create_sync", POINTER,
    POINTER, POINTER, POINTER, ctypes.c_char_p, POINTER, ctypes.c_int, POINTER, error_place,
)
store_password = function(
    secret, "secret_password_storev_sync", ctypes.c_int,
    POINTER, POINTER, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, POINTER, error_place,
)


def call(wanted, *arguments):
    """Returns what was returned, and the text of the error."""
    error = ctypes.POINTER(Error)()
    result = wanted(*arguments, None, ctypes.byref(error))
    return result, error.contents.message.decode() if error else None


def attributes(service):
    table = new_table(ctypes.cast(glib.g_str_hash, POINTER), ctypes.cast(glib.g_str_equal, POINTER))
    insert(table, b"service", service)
    return table


if sys.argv[1] == "item":
    service, error = call(get_service, OPEN_SESSION)
    assert not error, error
    collection, error = call(get_collection, service, b"default", NONE)
    assert collection, error
    value = new_value(b"the value", -1, b"text/plain")
    item, error = call(create_item, collection, None, attributes(b"new"), b"New", value, REPLACE)
    sys.exit(None if item else error)

ends = {}


def store(name):
    service = name.encode()
    stored, error = call(store_password, None, attributes(service), None, b"New", service)
    ends[name] = "stored" if stored else error


threads = [threading.Thread(target=store, args=(name,)) for name in sys.argv[2:]]
for thread in threads:
    thread.start()
    time.sleep(0.2)
for thread in threads:
    thread.join()
for name in sys.argv[2:]:
    print(name, ends[name])
