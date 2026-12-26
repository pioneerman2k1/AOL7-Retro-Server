# Working notes

Setup, pages and encryption are covered in [SETUP.md](SETUP.md).
Tests: `python -m unittest`

## State
Tested with real AOL 7.0 clients (UK rev. 4114.540 and US rev. 4114.566) on Windows 98:
**it signs on, shows a Welcome window, checks passwords, answers keywords and signs off**, over TLS 1.3
through the relay. Mail, chat, instant messages and the web do not work.

- `patch_client.py`: turns off the client's security handshake. Required, see below.
- `p3.py`: packet framing. `fdo.py`: atom streams (plain form only).
- `windows.py`: builds windows. `pages.py`: keyword pages. `relay.py`: encryption.
- `accounts.py`: screen names, salted scrypt hashes in `accounts.json`.
- `server.py`: the server.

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
8. Closing AOL: `Uz`; it hangs unless the server sends `XS` + 00.
9. `Tr` (`...a446`) comes about every 90 s; meaning unknown, needs no reply.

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
- Save the screen name in AOL's own list, so it can be picked at sign-on.
- Instant messages: `Coolapi.dll` names BOS, OSCAR's main server, so 7.0 may be able
  to use an OSCAR server directly. Untested.
- If the server stops mid-session AOL does not notice, and must be ended by hand.
- Toolbar buttons: unsupported requests only clear the hourglass (unit-tested, not
  yet tried in AOL).

## Relation to the aol_server scripts
This server was written separately. It uses the frame layout documented for AOL 3.0/4.0
(CRC-16/ARC, sequence numbers, two-letter tokens), which the tested 7.0 client accepts.

## Source of protocol facts
https://github.com/kachowtowmater/aolserver (`re/NOTES.md`). It has no license,
so no code was copied from it.
