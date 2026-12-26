"""The screen names AOL offers at sign-on.

AOL keeps them in a record of its own database: how many there are, then 22 bytes for
each. "New User" (shown as "Existing Member" or the like) and "Guest" come after the
members. The list can hold names from elsewhere, so it is read first, one entry at a
time, and only added to.
"""
import fdo

ANSWER = b"zN"  # our own token: AOL sends the entry it was asked for
RECORD = bytes.fromhex("14000010")
SIZE, SHORT = 22, 10  # bytes per entry; names up to SHORT are padded and followed by a phone number
MOST = 7              # members in one list
SELECT, LEAVE, OFFSET, GET_TEXT = (5, 19), (5, 15), (5, 23), (5, 17)
KIND, START, APPEND, END = (5, 1), (5, 20), (5, 11), (5, 2)  # idb: write a record
NEW_BUFFER, BUFFER_TOKEN, BUFFER_ATOM = (4, 0), (4, 6), (4, 18)  # a request of our own making
BUFFER_TEXT, SEND_BUFFER = (4, 1), (4, 8)
USE_RESULT = (0, 10)  # uni_use_last_atom_string: run an atom on the text just read
NUMBER = b"5555555555"
AFTER = {"New User": NUMBER, "Guest": b"7777777777", "New Local#": b"5555555550"}  # as AOL writes them


def ask(place: int) -> bytes:
    """Make AOL send entry number ``place``, counted from 0."""
    a = fdo.atom
    return fdo.stream(a(NEW_BUFFER, b"\0\0\0\x9f"), a(BUFFER_TOKEN, ANSWER), a(BUFFER_ATOM, bytes(fdo.DE_DATA)),
                      a(SELECT, RECORD), a(OFFSET, (1 + place * SIZE).to_bytes(2, "big")),
                      a(GET_TEXT), a(USE_RESULT, bytes(BUFFER_TEXT)), a(LEAVE), a(SEND_BUFFER))


def entry(name: str) -> bytes:
    data = name.encode("latin-1", "replace")
    if len(data) <= SHORT:
        data = data.ljust(SHORT) + b"\0" + AFTER.get(name, NUMBER)
    return data[:SIZE - 1].ljust(SIZE, b"\0")


def save(names: list) -> bytes:
    """Write the whole list: these members, then the entries AOL always has."""
    everyone = [*names, *AFTER]
    return fdo.stream(fdo.atom(KIND, b"t"), fdo.atom(START, RECORD), fdo.atom(APPEND, bytes([len(everyone)])),
                      *(fdo.atom(APPEND, entry(name)) for name in everyone), fdo.atom(END))
