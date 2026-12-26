# Working notes

Setup, pages and encryption are covered in [SETUP.md](SETUP.md).
Tests: `python -m unittest`

## State
Tested with real AOL 7.0 clients (UK rev. 4114.540 and US rev. 4114.566) on Windows 98:
**it signs on, shows a Welcome window, checks passwords, answers keywords and signs off**, over TLS 1.3
through the relay. Screen names are saved in AOL's own list, and toolbar buttons open a page or
say the part is not available. **Instant messages and the buddy list work** between the two builds.
Mail, chat rooms and the web do not work.

- `patch_client.py`: turns off the client's security handshake. Required, see below.
- `p3.py`: packet framing. `fdo.py`: atom streams (plain form, plus the prefix for protocols above 31).
- `windows.py`: builds windows. `pages.py`: keyword pages. `relay.py`: encryption.
- `names.py`: the list of screen names AOL offers at sign-on.
- `accounts.py`: screen names, salted scrypt hashes in `accounts.json`.
- `oscar.py`: instant messages, buddy lists (JSON per member in `buddies`), away, blocking.
- `tunnel.py`: the private network inside the connection that messaging uses.
- `server.py`: the server.
- `setup-tool/`: Windows program that prepares AOL on the old PC, same rules as `patch_client.py`.

Two framings, chosen by the client after the FLAP hello:
- UK 4114.540 switches to P3 (steps 2-3 below).
- US 4114.566 stays with FLAP: each request is one frame on channel 2 holding what a P3
  DATA frame would (token, stream id, atoms). There is no INIT, ACK or CRC, and replies
  go the same way.

What happens on the wire:
1. Client: FLAP hello `2a01241c000400000001`. Server: `2a010000000400000001`.
2. Client: P3 INIT with a CRC. Server: ACK.
3. Client switches to `**` in place of the CRC. Replies must do the same, or the
   client answers with NAK `01` (bad CRC).
4. Client: token `01` (meaning unknown), then `Dd`: screen name and password as
   de_data atoms. "Existing Member" sends "New User" and a blank password, so the
   server puts the client online and shows its own form (token `zS`). Until the
   password is right, every other request is refused.
5. Server: `aT` stream with async_online and uni_wait_off. Client is online.
6. Windows are `aT` streams; over 900 bytes they go as `at` + 4-byte id pieces.
7. Keyword: `Kk`, word in de_data. Our buttons: `zA`, page number as 4-byte de_data.
   AOL's own buttons and menus: `f1`, form number as 4-byte de_data (`FORMS` in `pages.py`).
   With a response id (1,7) it was a click and the window must echo it; without one AOL
   asks in the background and wants no window. `K1` means the window is already open.
8. Closing AOL: `Uz`; it hangs unless the server sends `XS` + 00.
9. `Tr` (`...a446`) comes about every 90 s; meaning unknown, needs no reply.

## Screen names in AOL's list
The list is record `14000010` of AOL's database: a count byte, then 22 bytes per name. Names
up to 10 characters are padded with spaces and followed by a phone number. "New User",
"Guest" and "New Local#" come last; AOL allows seven members before them. AOL's own stored
scripts show how to use it: protocol 5 reads and writes records, and (0,10) runs an atom on
the text just read. After sign-on the server has AOL send each name (token `zN`, ours) until
"New User", then writes the list back with the member added. The list shows it at sign-off.
AOL's password box there holds 16 characters, hence the limit in `accounts.py`.

## Instant messages
AOL 7.0 contains a copy of AIM (`Coolapi.dll`, `chat.tol`) that speaks OSCAR on a
connection of its own. It starts only after this exchange:
1. Server: `async_set_screen_name` (13,37), or AOL shows people as "New User". Then
   `async_online` (13,4) with data `01`; empty means "without internet" and stops here.
2. Client: `ye`, asking for a network where packets travel over UDP. Requests are fields
   of type, length, value, without a stream id. A length of 128 or more takes two bytes
   with the top bit set (`80 9e` is 158). Server: `ye 08 00`, refused.
3. Client: `ya`, the same with packets inside this connection. Server: field 03, an
   address for AOL's own network adapter. From then on `yc`
   with an IP packet in field 00 goes both ways.
4. Client: `BR`. Server: `buddy_connect_string` (73,1), `1:host:port:ticket`. Protocol 73
   needs the prefix byte (`F0 09 01`); without it AOL ignores the reply and repeats `BR`
   every minute.
5. Client connects to that host. It is inside the adapter's network, so the packets come
   to us and `tunnel.py` answers them. OSCAR starts with the server's hello.

Do not give the adapter the PC's own address. AOL then connects directly and it works,
but at sign-off Windows 98 loses its route to that address, and messages skip the relay's
encryption.

OSCAR details that matter to AOL: user class 04 (with 10, it asks whether to accept a
message from "the Internet user"), and the full set of limits in the list-rights reply
(before that AOL reported a full buddy list).

The US build asks the server for its Buddy List (menu) and IM window (button). Atom (73,0),
which AOL's own buttons use, opens them: 07 the list, 10 (hex) a new message.

## Dial-up sounds
AOL follows a script, `csl\tcp.csl` (plain text), to connect over a network. The setup
program can replace it with one that shows the dialing steps (`PICTURE`, `MSG`, `WAIT`)
before connecting. Scripts cannot play sounds, so it also adds a small section to
`tool\csl.cct`, which runs them; `setup-tool/dialup.c` explains how. Both files are the
same in every build seen, apart from dates. `dialsound.py` computes the sound, so there
is no recording to license.
Tried on 4114.540 (UK) and 4114.566 (US) in Windows 98: steps, sound, cancel and undo. The
US build of December 2001 was only checked file by file.

AOL can also really dial: with a pretend modem on the serial port, `csl\aolnet.csl` waits
for `UQKT1` and `login`, answers `aol`, waits for `Connected`, and then sends the same
frames as over TCP. Tried once with the UK build; it is not part of this project.

## The security handshake
The client sends `Wh` and waits for a reply we cannot produce. In `tool\sec.cct` a
flag at file offset 0x236D4 (address 0x6C8236D4) decides whether this runs. At 0 the
client skips straight to "sign-on may proceed", as in AOL 4.0's `aolsec.aol`.
`patch_client.py` finds the flag through two code patterns that read it, so other builds
may work; both must point to the same flag. It can undo the change.
The session is then unencrypted, hence relay.py. Restoring AOL's own scheme would mean
replacing the AOL certificates stored (scrambled) in sec.cct and rebuilding its custom
handshake, to end up with ciphers from around 2000. Not worth it.

## Next
- Buddy Chat, buddy icons, file transfer and warnings are not supported.
- If the server stops mid-session AOL does not notice, and must be ended by hand.
- Read and Write open AOL's own mail windows, but there is no mail behind them.
- Menu entries not listed in `FORMS` get a window without a proper title.

## Relation to the aol_server scripts
This server was written separately. It uses the frame layout documented for AOL 3.0/4.0
(CRC-16/ARC, sequence numbers, two-letter tokens), which the tested 7.0 client accepts.

## Source of protocol facts
https://github.com/kachowtowmater/aolserver (`re/NOTES.md`). It has no license,
so no code was copied from it.
