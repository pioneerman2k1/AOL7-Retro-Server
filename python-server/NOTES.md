# Working notes

Setup, pages and encryption are covered in [SETUP.md](SETUP.md).
Tests: `python -m unittest`

## State
Tested with real AOL 7.0 clients (UK rev. 4114.540, US rev. 4114.566, Canadian rev. 4114.68a and the German one of July 2002) on Windows 98:
**it signs on, shows a Welcome window, checks passwords, answers keywords and signs off**, over TLS 1.3
through the relay. Screen names are saved in AOL's own list, and menus and toolbar buttons open a page,
a web site or a window. Two of them have only a front page (`landing.py`), made from saved pages of 2001;
Newsletters, Send a Page, Parental Controls, Sign On A Friend, Mail Center and Radio@AOL (`services.py`) and the list of chat rooms (`chat.py`)
are laid out like the real ones;
two say "not available yet", because nobody found what they looked like (`pages.MISSING`). **Instant messages, the buddy list,
chat rooms and mail work** between the builds, and **web pages** open in AOL's browser.

- `patch_client.py`: turns off the client's security handshake. Required, see below.
- `p3.py`: packet framing. `fdo.py`: atom streams (plain form, plus the prefix for protocols above 31).
- `windows.py`: builds windows. `pages.py`: keyword pages. `relay.py`: encryption on a modern PC.
- `names.py`: the list of screen names AOL offers at sign-on. The entries after the members have other names in the German AOL.
- `language.py`: which language a member's AOL is in, and `tr()`, which looks up `german.py`. Nothing in the sign-on tells the
  language, so the server first reads AOL's list of screen names: it ends with "Neues Mitglied" instead of "New User". Without
  an answer within five seconds it goes on in English. German pages are in `content/de`, German pictures in `pictures/de`.
  In English for everybody: what members write, board names, the welcome mail, CleverKid, dice rolls, and saved web sites.
  `aol7patch.exe` has its own choice of language, English at first, kept as `aol7language.txt` in AOL's folder, and its own German in `words.c`. Why
  something was not sent it tells the server in English, and the server translates that like its own words (`told()`). The names of
  things are those in the German AOL's own menus; the other words are ours.
  **The German should be reviewed by a native speaker.** It was checked with a spelling and grammar program and against the English,
  but no native speaker has read it yet.
- `accounts.py`: screen names, salted scrypt hashes in `accounts.json`. `add` also puts `welcomemail.txt` into the new mailbox. `SignUp` lets people do it in AOL (`--no-sign-up` turns it off):
  the form sends its fields with the token of the sign-on form, `zS`; alone, 1 asks for it and 2 leaves it. The server and `accounts.py` take turns with a file `accounts.json.lock`.
- `oscar.py`: instant messages, buddy lists (JSON per member in `buddies`), away, blocking.
- `bot.py`: the optional chat bot, a messaging session without a connection. `unlock.py`: opens messages that relays locked for it, and locks its answers.
- `styled.py`: chat lines with fonts and colors, made safe; `setup-tool/styled98.c` does the same for encrypted rooms.
- `chat.py`: chat rooms, and Buddy Chat's private ones.
- `boards.py`, `boards.txt`: message boards, kept in `boards.db`.
- `mail.py`: mail between members, kept in `mail.db` (SQLite). `sealed.py`: the server's part in locked messages.
- `files.py`: attached files. `internet.py`: mail to and from the internet.
- `sites.py`, `keywords.txt`: keywords for web sites, and channels. `myaol.py`: My AOL. Their pages are at `start.test` in `web.py`.
- `tunnel.py`: the private network inside the connection that messaging and the browser use.
- `welcome.py`: the Welcome window, laid out like the one of October 2001. `pictures/draw.py` draws its pictures; they are ours.
- `layout.py`: windows with exact places. `art.py`: sends the pictures. The look of AOL 7.0 (cream windows, blue buttons) is in `windows.py`, taken from the
  forms inside AOL and pictures of AOL 7.0. Windows of which no picture was found follow that look; they are not copies.
- `content`: pages. `welcomekids.txt` is the Welcome of members with the limit "kids". Pages and Welcome leave out what a member cannot open (`Link._works`). The news and the guests of AOL Live are real ones of 2001 and 2002, in our own words, from America Online's press releases
  and www.aollive.aol.com as the Internet Archive saved them. Do not add any without such a source.
- `landing.py`: front pages of AOL Anywhere and the AAdvantage rewards program.
- `services.py`: Newsletters and Send a Page ("Message to Pager"), after a recording of AOL 7.0 (Canada, revision 4114.256) made in
  2017, "AOL 7.0 Footage - UI & Front Page Links" at the Internet Archive (`aol7footage-ui`). By then Newsletters was empty; what it held
  in 2001 is not known. The paging companies are those of the Canadian version. PageNet's logo and advertisement are left out.
  The other windows follow recordings of AOL 7.0 too: Parental Controls, "AOL Preferences Guide" at 62 s; Mail Center at 460 s, the chat room
  list at 565 s and Sign On A Friend at 870 s of "AOL Buddy Wallpapers", both in `aol7footage-ui`; Radio@AOL, a television program of
  October 16, 2001 (`g4tv.com-video3776`) at 211 s, and AOL's press release of that day (more than 75 stations). Layout and short labels are
  AOL's; pictures and longer texts are ours. What differs on purpose: Sign On A Friend says that the $50 was AOL's offer; Mail Center tells about
  new mail where an advertisement was; the list of rooms has no categories, because the server has none; Radio@AOL plays nothing and lists only
  the kinds of stations that can be read in the recording (there were more). `PARTS` says how each drawing is cut: AOL cannot show text on a
  picture, so the drawing leaves gaps for it. Screens with 256 colors show only 216 of them well, so large areas use 00, 33, 66, 99, cc and ff.
- `web.py`: the web proxy for AOL's browser, on by default with pages of 2001. It is not private from whoever runs the server, not even
  over TLS or with the relay: pages are opened here to be cleaned up. SETUP.md says what that means for members. `ads.py`, `ads.txt`: what saved pages show where an ad was lost.
- `server.py`: the server.
- `setup-tool/`: Windows program that prepares AOL on the old PC, same rules as `patch_client.py`.
  Its copy in AOL's folder is also the relay on the old PC, see Encryption on Windows 98.

Two framings, chosen by the client after the FLAP hello:
- UK 4114.540 switches to P3 (steps 2-3 below).
- US 4114.566 stays with FLAP: each request is one frame on channel 2 holding what a P3
  DATA frame would (token, stream id, atoms). There is no INIT, ACK or CRC, and replies
  go the same way.

The German build has the same `sec.cct` as the US one. Its menus ask for other numbers (`pages.FORMS`) and its favorite
places for German keywords (`pages.ALIASES`); services that only AOL Germany had are in `pages.MISSING`. The server's own pages and windows
are in German (`language.py`).

The Canadian build tested is the edition of a bank, with links to it in the Favourites menu and two buttons. It looks like
the US build, but nearly every menu entry asks for its own window number (`pages.FORMS`, `PLACES`). To find these for another
build, click each entry and read the log: in AOL's files a number stands *after* the name of its entry, which is easy to get
wrong. Online Clock sends its number as an address. Its list of locations is empty until TCP/IP is added in Expert Setup.
AOL Access Phone Numbers never asks the server, and can hang when it waits for a modem.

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
   To close a window: select it with (1,9), then (15,19) with `0102` runs what follows up to (0,7) `01` only if that worked.
   Without it, (1,3) closes whatever window is in front.
7. Keyword: `Kk`, word in de_data. Our buttons: `zA`, page number as 4-byte de_data.
   AOL's own buttons and menus: `f1`, form number as 4-byte de_data (`FORMS` in `pages.py`).
   With a response id (1,7) it was a click and the window must echo it; without one AOL
   asks in the background and wants no window. `f2` + form number is a menu entry too. `ur` is a favorite place: (0,14) holds
   `aol://1722:KEYWORD`, or `aol://1391:` and a number (`PLACES`). A hot key is `Kk` with the word in (0,14). `ji` and `Ln` ask for a
   member's profile and where a member is. `K1` means the window is already open.
   The US build's IM button asks for form `2ceeae`. The Buddy List's own action for it, (73,0) 16, does nothing while that list is closed.
8. Closing AOL: `Uz`; it hangs unless the server sends `XS` + 00.
9. `Tr` (`...a446`) comes about every 90 s; meaning unknown, needs no reply.

## Many members at once
Tried with 200 simulated members on Linux (one processor, 170 MB, encrypted): all signed on within 17 seconds, then chatted, wrote instant
messages and opened pages. A page takes up to 6 seconds if all ask at the same moment. `accounts.TURNS` lets two passwords be checked at a
time, because each check takes 16 MB: without it, 50 sign-ons at once stopped a server with 256 MB. `MAX_CONNECTIONS` (300) keeps the
server below the 1024 open files Linux allows; whoever comes after that is disconnected. SETUP.md tells it to those who run a server.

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

Buddy icons travel inside the instant messages, and need nothing from the server. Notify AOL sends SNAC 04/12:
the name, then a comment with a 2-byte length. The answer is an empty 04/13.

## Pictures AOL does not have
A window that names a missing picture stays hidden (the UK build's Address Book does). AOL asks with `fh`: for each picture
a request number (0,60) and the picture's id (27,2). The answer repeats the number, then (27,11), "size unknown", to go on with the
window, and in another stream (27,8), "there is none". AOL reports the rest with `fh` and `ff`, which need no answer.
A picture the server has is sent in one stream: the number, (27,9) width and height (16 bits each, high byte first), (27,5) the
data, as often as needed, and (27,13), "complete". The data is a 40-byte header (`art._packed`) and a GIF. With a wrong header
AOL complains about low memory again and again. It keeps every picture it gets, so changed ones need a new id; ours are made from the contents.

Exact places: a window or group with orientation (16,8) `5b`, (16,77) 1 and (16,94) 1 puts what is in it at (16,80) x, (16,81) y,
with (16,78) width and (16,79) height, in pixels from the corner of the window, also inside groups. Without the last two of the
three, everything goes one below the other. (16,82) is the background color, but not of text areas: put them on a colored
group with (16,37) 0 and (16,39) 1. A text area shows HTML with links if (25,0) and (25,15) are in it,
but then it never has a scroll bar. For long texts use (25,0), (25,4) 1 and (16,3) 1; with (25,0) alone the links do nothing. AOL knows `&amp;` and `&#149;` but
drops `&#x27;`, so apostrophes stay as they are. A link to `aol://1722:` and a keyword comes
back as a favorite place. The empty area after a link that ends the text belongs to that link.

## Chat rooms
`chat.tol` runs a room once atom (11,0) is used on its window. It expects a view tagged 0x100
and a list tagged 0x101, and takes these tokens (person = number in the room, 1 byte):
- `CA` person, name, 0: arrives. `CB` person: leaves.
- `AA` person, text, 0: says something. `A&` is the same with a character set.
- `Ab`: a line with the name in it, for `OnlineHost`: size of the name + 2, character set (2 bytes, 0), name, then the text likewise.
- `AB`: likewise a line with the name in it. `AC`, `AD`: also change the title. Not used here.

The list tags its entries with the person's number, so no other field may have a tag that
low. The window reports its end through criterion 2 (7 never came); the report must be answered
or AOL shows an hourglass and then an error.

The view for the people sends its selected entry on a double click, with their name as text. "Send Message" opens AOL's own
window, form 29b443, with `uni_invoke_local` (0,20): fields 1 (name) and 2 (message) can then be filled in the same stream. Opened
with (73,0) instead, it is not the current window, and the name lands in whatever is.

If the room's window is gone when the first `CA` arrives, the US build loses its connection. Keyword `slingo` therefore sends its
page before the room. Ignoring, dice and rooms like "Lobby 2" are done by the server.

Only the US build has AOL's own room window (form 2cd282), so the server sends one to all builds. It is laid out like the window of AOL 7.0 UK
in a YouTube recording (T7LDP47dCTM, at 2:40). What differs on purpose:
- The font bar uses AOL's own commands and little pictures, (25,6), (25,9), (25,10) and (25,20). The real chat window has no buttons
  for the size; those are from AOL's window for instant messages. Its button with a smiley is missing.
- AOL's field sends what was typed as HTML, with tags typed by hand as they are. Nobody's HTML is passed on: `styled.py` keeps the words, up
  to 9 changes of style, and unknown tags such as `<grin>` as text. In encrypted rooms the relay does this, before locking and again
  after opening a line, because the server cannot.
- **A line must stay short.** AOL showed one of 340 bytes of HTML, stopped showing anything after 380, and crashed after 1,870. The limit
  here is 320: what does not fit loses its last styles, then its last words.
- Each line ends in the usual style, or AOL writes the next person's name in the style of the line before.
- Relays from before there were styles get a plain window, and say nothing with their record V. In a room with both, they see the words.
- What the menu "Chat Options" held is not known. The button opens a page that says so and names what works here.
- "Notify AOL" is a short form of ours (token `zH`). The report goes to the server's owner, without the lines of the room.
- "Eject" is an addition, for the member who opened a private room.

"People Here - 5" is a label the server rewrites with (16,24). Select window and label with (1,9) and (1,10); if the window is gone, (15,19) and (0,7) skip the
rest. Close both selections with (1,29), the label's and the window's: otherwise AOL shows one error after another and has to be ended.
The label must not carry the tag of AOL's own form (0x105), or the list stays empty.
The text of the room needs (16,33) 1, or it does not scroll down to new lines, and (16,67) `6000`, or nothing new is shown once it is full (after about
40,000 characters). With it the oldest lines go. AOL's own window for instant messages has both.
People and lines that arrive while AOL still fetches the pictures of the window are lost, with an error. The Welcome window therefore
names these pictures too, hidden, so AOL has them before the first room.

Buddy Chat is not the one of AIM: `Coolapi.dll` has no chat rooms and no file transfer. AOL sends `3Y` on the main connection, fields
marked by (1,10): 6 names, 2 message, 5 room, 7 a keyword, 11 what kind. Atom (1,8) with the number of (1,7) selects its window.

A list (object type 4) of the server's own holds buttons (type 6) as its lines. A double click on one runs its action, so each
line sends its number. The list of rooms, the Member Directory and the message boards work this way. A button or line that sends a
token with data of its own (14,12) sends only the first 4 bytes of that data.

A field with more than about 90 characters comes in pieces, over several requests with the same token: (0,4) with the atom it
is, (0,5) with data as often as needed, (0,6) with the last. The request is complete when it ends with (0,2). See `fdo.whole`.

Packets get their numbers when they are built, so join them in the order they were built. If one arrives out of order, AOL shows
nothing, waits, and then drops the connection.

## Message boards
All builds still hold windows from the time before: 2000bd (list of boards), 200058 (folders), 200726, 200072 and 200743 (messages),
200065 ("Add A Message"). They open with (0,20), but 2000bd first asks the server for form 2000be, which nobody has, Post in
200065 sends nothing by itself, and some buttons are blank. The server therefore sends windows of its own with the same words.

The list looks like the board of the Radio@AOL Beta Test in a picture of AOL 7.0: the text on top, "Subjects" and "Postings", violet buttons and a violet bar.
Columns in a list are a tab character in the line and (16,18) with the place of the column. A button cannot start the request of the chosen line,
but it can send the line's words: `zD`. The server looks them up in the window it sent last, so equal lines get a number.

Polls and pictures are additions of this server. No source was found that shows either on a board of AOL 7.0, and the program's own form 200065
has only a subject and a text. A poll is a list whose lines vote. A picture is added and shown in AOL's browser, which can send files and knows
GIF and JPEG. `boards.checked` takes comments and what a camera wrote (Exif) out of it.

## Mail
AOL's mail tool runs the mailbox, Read and Write windows. Requests, with the number of the
message in 4 bytes:
- Atom (17,29) opens AOL's mailbox: 1D new, 1E old, 1F sent. The German AOL opens new mail itself and then asks for window
  `2cedb4` as well. Opening the mailbox a second time leaves its Old and Sent tabs empty, so that request gets no window.
- `m7`, `m9`, `m8`: the lists New, Old and Sent. `m3`, atom (17,43): open a message.
- `m2`, (17,43) and (17,44): 2 keep as new, 3 read, 4 delete, 6 delete from Sent. Codes 3, 4
  and 6 come from reading the mail tool, 2 was seen.
- `oS` and `oR`, (0,14): Status and Unsend. The server shows a window of its own.
- `mN`: send. Arrives in several requests up to atom (17,2). The text is HTML, packed with zlib
  and cut up with atoms (0,4) to (0,6). (17,4) says sent; (17,5) and (17,6) refuse with a reason.

An attached file is announced in the message by (17,7), kind (17,20), name (17,21), size (17,22) and (17,8). In a mail that is shown,
these must come before the first piece of text and the kind must be 1, or AOL shows no file. Row flag 1 in a list means "has a file",
2 "has a picture". `files.py` explains how files travel. AOL undoes the escape `5D` only after it has looked for `5D` and `5B`
themselves, so other bytes must not be escaped. Without `tj` first, a file lands at the top of the disk. `eD` asks for a file.
When AOL has sent one, it needs `fX`, or it refuses every other file until the next sign-on.
Atom (17,26) asks for a return receipt.

Atom (17,29) opens the mailbox like the Read button does: 1D the new mail, 1E the old. Opening its form 291497 directly
shows a list with the wrong rows. Keyword `mail` uses it. Atom (17,54) opens Write Mail, as in AOL's own menu.

A list is atom group 9, a message group 17; `mailbox()` and `message()` show the order. Each
piece of text needs its type (0,22) in front, or AOL takes it for a file. Dates count seconds
from 1980, not 1970; one byte `10` in front leaves out the time of day. The mailbox keeps its
lists until it is closed, so Keep As New and Unsend only show after opening it again.

"You've Got Mail": action 80 (hex) of AOL's main window (atom (1,9) value 1, then (2,1)) raises
the mailbox flag, 81 lowers it. The same in both builds. The voice that belongs to it did not play,
so the server plays it with (13,15) and the name of the sound, 4 seconds after sign-on: AOL drops
a sound that comes while "Welcome" still plays.

## The web
AOL shows pages with the Internet Explorer of the PC and sends all requests to a proxy.
`tool\www.tol` reads the proxy from records of AOL's own database: 14000080 or 14000081,
copied to 14000058. A record is a count (2 bytes, little endian) and that many zero-terminated texts,
names and values in turn: `proxHTTP`, `portHTTP`, `proxOpt`, `proxHTTPS`, `portHTTPS`, `proxIE3HTTPS`,
`portIE3HTTPS`. AOL's own values were `ie3.proxy.aol.com` (US) and `uk.proxy.aol.com` (UK), port 80.

At sign-on the server writes 192.0.2.1 port 11523 there. Both builds used port 11523 (for "TurboWeb", plain http proxy
requests) even when the record said 8080, so both ports are answered. That address is inside the adapter's
network, so the requests arrive as `yc` packets, many connections at once, encrypted along with the rest.
Atom (48,15) with an address opens the browser. An address typed at the top of the window is opened by AOL itself.

AOL also calls `absync.aol.com` (address book) and `sa.payment.aol.com` by itself. The server refuses these, so
nothing goes to today's owner of those names. Errors must have an error status: Internet Explorer runs whatever
comes back for a script. It hides error pages shorter than about 512 bytes, so ours are longer.

Pages from a year are kept in `webpages` (`web.Shelf`), only good answers: redirects depend on dates that are kept in memory.

`web.py` tries https first and gives the browser http, so links and redirects lose their "s" and cookies
their "Secure". Modern pages (`<!doctype html>`) are stripped of scripts and styles. It looks a name up
once and connects to that very address, only if it is public, so members cannot reach the server's own network.

## Several servers
AOL looks up one name in the hosts file. `setup-tool/servers.c` copies the setup program to
AOL's folder as `aol7start.exe`; under that name it checks the list in `aol7servers.txt`,
changes the hosts file if needed and starts AOL. AOL's connection scripts (`csl`) have no way
to go on after a failed connection that we know of. Behind the relay, the relay does this.

## Dial-up sounds
AOL follows a script, `csl\tcp.csl` (plain text), to connect over a network. The setup
program can replace it with one that shows the dialing steps (`PICTURE`, `MSG`, `WAIT`)
before connecting. Scripts cannot play sounds, so it also adds a small section to
`tool\csl.cct`, which runs them; `setup-tool/dialup.c` explains how. Both files are the
same in every build seen, apart from dates and, in the German one, the title in the script (`LANGUAGES`). `dialsound.py` computes the sound, so there
is no recording to license.
Tried on 4114.540 (UK), 4114.566 (US) and 4114.68a (Canada) in Windows 98: steps, sound, cancel and undo. The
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

## Encryption on Windows 98
`relay98.c` listens on 127.0.0.1:5190, where the hosts file sends AOL, and speaks TLS 1.3 to the server.
- `secure.c`: TLS by [picotls](https://github.com/h2o/picotls) with its small built-in ciphers. Only
  ChaCha20-Poly1305 (fast without special instructions, no tables that leak timing), key exchange X25519MLKEM768,
  or X25519 with servers before OpenSSL 3.5. The certificate must be the given one, byte for byte.
- `libc98`: the few C functions the libraries need, so there is no C runtime to install. Windows 98's random
  numbers are mixed with timers, mouse and memory state, more of it with everything AOL sends.
- `seal.c`: how a mail is locked, described at its top. `mail98.c`: finds mail in AOL's traffic, and the records
  exchanged with the server. The protocol name `aol7-private` in the TLS handshake turns this on; other clients see
  "(Encrypted)" instead.
- A relay sends a mail readable only if every address typed has an @. Otherwise only atoms on a list (addresses, start, end) pass,
  the rest is locked or dropped. The server has no say in this.
- An attached file: ChaCha20 and HMAC-SHA256 with keys made from the message's key. A changed one ends the connection. Each receiver
  has a tag of their own (table `file_tag`), made with a key that only they and the sender know, so no receiver can make
  another file for the others. Such a mail is version 3 in `seal.c`: whoever opens it also learns that a file belongs to it.
- Mail in a window: the server decides which pieces of a text it puts there, so `show()` in `mail98.c` takes them only in their order, once and all of
  them, and says so if some are missing, if the subject or the sender is another one, or if the file is not there. Words that were not
  encrypted are never shown together with words that were.
- `<name>.who` holds at most 4000 people. When it is full, new keys are refused, not trusted without a word.
- What AOL sends to the web's ports must not look like the start of a messaging connection, or it is dropped: it would leave readable.
- The server sends a sign of life every 30 seconds. After 100 seconds without one, the relay signs AOL off with `XS`.
- cifra, the library with ChaCha20-Poly1305, adds 16 zeros of padding where the standard adds none (lengths that are a multiple
  of 16). That is as safe, but other libraries cannot open these messages: `unlock.py` does the same.
- `icons.c`: keeps AOL's own shortcuts (to `aol.exe` and `aoltray.exe` in the chosen folder) and puts Start AOL in their place.
- `im98.c`: instant messages. They sit in TCP packets inside AOL's connection, which must keep their size. So the relay
  blanks the words there and sends them locked just before; the other relay puts them back in the same place.
  Packets that come again are blanked or repeated from memory, and anything damaged is blanked. Field types and
  sizes stay readable, so the server sees how long a message is.
- An instant message fits only its own number and channel. The server can hold one back, but not show
  it twice: `<name>.got` keeps the numbers of the last 8192 messages and chat lines.
- Every locked message names the sender's whole key (since version 2 in `seal.c`), so the server cannot pass off part of another
  key as theirs, not even the first time two people write. Version 1 did not, and is no longer opened.
- An unlocked message is shown only if it starts with the exact words "[Not encrypted]", which the server adds. In German they are replaced
  by words of the same size.
- Private chat rooms (Buddy Chat): the relay locks each line for everybody in the room, one box each as in mail, and always with
  the same size. "Everybody" are those whose arrival the server announced with `CA`, so whoever can read is in the list on the screen.
  Keys are asked for once per arrival. A line carries the number of the room and counts up, so one that comes twice or from another room is not shown.
  The relay itself writes whether a room is encrypted, in the place of a mark in the first line (`Ab`), and only that makes it stop locking.
  Other lines of the server's that mention encryption, in English or German, are replaced by "[...]".
  `//roll` alone leaves readable, because the server rolls. The first person's relay decides: without one the room is readable, and
  AOL says so. The server knows who is in a room, when they write, the room's name and the text of the invitation. It can hold lines back.
  Each line costs the sender three curve operations and one ML-KEM operation per person, so a full room is slow on a slow PC.
  Tried with a full room of 23, two of them real AOLs (UK and US). On a new PC a line reached the 21 simulated members within 0.2 seconds.
- Tested on Windows 98 with both builds: sign-on, locked mail and instant messages both ways. The recorded traffic (mail)
  and the running server's memory (instant messages) held no readable words.
- Opening a mail in a list costs one key operation each, so a full mailbox may take a while on a slow PC.

- Reviewed in December 2026 within the project (not by outside experts). `test_attacks.py` plays a dishonest server; the first 13 attacks in it
  all worked before that review. No way was found to read a locked message without a key. What remains is in SETUP.md, "What it does not do".
  The largest part of it: the server makes AOL's windows, so one that was changed to cheat can show a false one.

## Next
- Rooms that anyone can enter are readable by the server: it could enter them as well.
- Profiles are readable by the server.
- An away message (field 4 of 2/4) stays on the sender's PC, and the server gets a general sentence of the same length. For 2/5 or 2/15 it
  sends the reader's key to that PC (record `D`), which locks the message for them if they are on the member's Buddy List. The reader's
  relay fills it into 2/6, tied to the number of the request. So nothing is locked for people who never look.
- Who counts as a buddy: `buddies98.c`. AOL's requests 0x13/8 to 0x13/0A are recorded in `<name>.bud`, and the server's list can only take away
  from that. The first time there is no record, and the server's list is believed.
- AOL's automatic answer while away is a normal message with an empty field 4.
- The web: no typed `https://` addresses, forms on saved pages, or files over 4 MB. Tested in AOL with recorded pages of
  both kinds (2001 and today's); fetching them was tested apart from it.
- This AOL has no file transfer between members (use mail) and no warnings, so the server has neither.
- Without the relay, AOL does not notice when the server disappears, and must be ended by hand.
- The address book stays on the member's computer. AOL asks for a copy with `AN` ("ClientRequestList"), which gets no answer.
- The same numbers open the same windows in all three versions, with `(0,20)`: `2c840e` Preferences, `2917fb` Address Book.
- The US version keeps a calendar on disk (`2c436f`, `MyCalendar.html`) that must first register at `aolsvc.aolcalendar.aol.com`
  (`POST /_cqr/Synchronize`). It runs the answer as a script if the header `x-iamaze-pipe-status` is `ok`, so the answer opens the
  server's own calendar in that window. All versions then share the same dates.
- Internet mail was tested with stand-ins only.
- Menu entries not listed in `FORMS` get a window without a proper title.

## Relation to the aol_server scripts
This server was written separately. It uses the frame layout documented for AOL 3.0/4.0
(CRC-16/ARC, sequence numbers, two-letter tokens), which the tested 7.0 client accepts.

## Source of protocol facts
https://github.com/kachowtowmater/aolserver (`re/NOTES.md`). It has no license,
so no code was copied from it.
