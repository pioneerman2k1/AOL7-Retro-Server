# Set up your own server

What you need:

- **A server:** any computer that runs Python 3.10 or newer. Nothing else to install.
- **An AOL 7.0 computer:** a Windows 98 (or similar) PC or virtual machine with AOL 7.0
  installed. You supply your own copy of AOL; it is not included here.

Replace anything in `<angle brackets>` with your own details.

| Placeholder | Meaning | Example |
|---|---|---|
| `<server address>` | IP address of the computer running the server | `192.0.2.10` |
| `<relay address>` | IP address of the PC running the relay (step 6 only) | `192.0.2.20` |
| `<screen name>` | 3 to 16 letters, numbers or spaces | `Retro Fan` |

On Windows, type `python`. On Mac and Linux it may be `python3`.

## 1. Get the files

Download this repository and open a terminal in its `python-server` folder.

## 2. Create an account

    python accounts.py add "<screen name>"

It asks for a password (6 to 16 characters, as many as AOL's own box holds). Repeat for each person. People cannot
sign up by themselves. `python accounts.py list` shows the names; `password` and
`remove` change or delete one.

## 3. Start the server

    python server.py --host <server address>

Leave it running. If a firewall asks, allow private networks only. The server uses
TCP port 5190.

## 4. Prepare AOL 7.0 (once per old computer)

AOL 7.0 only trusts AOL's own servers, so it needs two small changes: its security
handshake turned off (one byte in one of its files), and your server's address in place of
AOL's. A small program does both, on the old computer itself.

**Get the program.** Run `setup-tool\build.bat` on a Windows PC with
[LLVM](https://llvm.org), Python and Visual Studio's C++ tools. It makes `aol7setup.exe`, a single
small file that also runs on Windows 98. To save people typing, put a text file named
`server.txt` with only your server's address in it next to the program (or several, one per
line, first choice first).

**Run it.** Copy it to the old computer, by CD, floppy or network, close AOL and start it.

1. It finds AOL by itself. If not, click **Browse**.
2. Type `<server address>`. Tick **Dial-up modem sounds** if you want them: AOL then acts
   out a phone call, with sound, each time it signs on. No modem or phone line is used.
3. Click **Set up**.
4. It says whether your server answers.

**More than one server.** Add each address and put them in order with **Up** and **Down**.
**Start AOL** on the desktop then uses the first one that answers, and says so if that is not
your first choice. Always start AOL with it; if a server stops while you are signed on, close
AOL and start it again. Each server has its own accounts, buddy lists and chat rooms, so you
need an account on every one. Only add servers you trust: they see your password there and
your messages. Use a different password on each.

To add or remove the sounds later, run it again with the box ticked or empty.

**Undo** puts AOL's files back exactly and removes the addresses, the shortcut and the sounds. The `hosts` file as it was
the first time is kept as `hosts.old`.

AOL 7.0 revisions 4114.540 (UK) and 4114.566 (US) have been tested with the server. If the
program says your version was not tried yet, please report whether sign-on works. The About
item in the Help menu shows the revision.

### By hand instead

1. Close AOL. Find `tool\sec.cct` in AOL's folder, usually `C:\Program Files\America Online 7.0`
   (US) or `C:\Program Files\AOL 7.0` (UK). Copy it to the computer with Python, and keep a
   spare copy.
2. Run `python patch_client.py <path to the copied sec.cct>`. Add `--check` to only look. It
   changes nothing if it is not certain.
3. Copy the changed file back over the original.
4. On the old computer, create a file named `hosts` with no extension in `C:\WINDOWS` (or
   add to the one there), containing:

       <server address>    AmericaOnline.aol.com

   `ping AmericaOnline.aol.com` in an MS-DOS window should now show your server's address.

## 5. Sign on

1. In AOL, choose **Existing Member** as the screen name and **ISP/LAN Connection** as
   the location, then **Sign On**.
2. Enter the screen name and password from step 2. From the next sign-on, the name is in
   AOL's own list with a password box below it. AOL may offer to store the password on
   that PC; Cancel skips it.

The Welcome window opens. Press Ctrl+K and type `help` for the list of pages.

**Messages and buddies.** The Buddy List opens a few seconds after sign-on. Click
**Setup** there to add people, or press Ctrl+I to write an instant message. Both people
need an account on your server and must be signed on. Lists are kept in the `buddies`
folder; the text of instant messages is never saved.

**Chat rooms.** Click **Chat**, or use keyword `chat`. Type the name of a room: Lobby is always
there, and a new name opens a new room that anyone on the server can see and enter. A room
ends when the last person leaves. What is said is not saved.

**Mail.** **Write** and **Read** use AOL's own mail windows. Mail goes to screen names on this
server only, never to or from the internet, and cannot carry files yet. The mailbox flag goes up
when there is something new. Mail you have read moves to Old Mail when you sign off. **Unsend**
takes a message back while nobody has read it. A mailbox holds 500 messages.

Mail is kept in `mail.db`, next to the server, **readable by whoever runs the server**. Tell your
members so. Copy that file while the server is stopped to back it up.

**The web.** Off until you choose where pages come from, by adding one of these when you start the server:

- `--web 2001`: pages as the Internet Archive saved them around that year. They suit the old browser best;
  some pages or pictures are missing, and forms do not work.
- `--web live`: today's web. The server handles modern encryption and leaves out what the old browser cannot
  use, but many sites will still look wrong or not work.

Click **Internet** (US) or **Web** (UK), or type an address at the top of the AOL window. Addresses start with `http://`,
also for secure sites, not `https://`; the server itself uses https where the site has it.

Pages are fetched by the server, so **web sites see your server's address, for everything your members open**.
Turn the web on only for people you trust with that. Members cannot reach your own network through it.
Whoever runs the server could read what passes through, so members should not type passwords for real accounts.

## 6. Encrypt it (needed beyond a network you trust)

AOL sends everything readable, passwords included. `relay.py` runs on a modern computer
next to the old one and encrypts the rest of the way.

On the server, make a certificate once (`openssl` comes with Git for Windows, Mac and
most Linux systems):

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=aol7 -keyout server.key -out server.crt

Start the server with it:

    python server.py --host <server address> --port 5191 --cert server.crt --key server.key

Give each person `server.crt`. **Never share `server.key`.** On the modern computer next
to the old one, they run:

    python relay.py <server address> --cert server.crt --listen <relay address>

The relay also takes several servers, first choice first, and picks one at each sign-on.
Give their certificates in the same order:

    python relay.py <server address> <second server> --cert server.crt second.crt --listen <relay address>

With the relay, make the list there and enter only `<relay address>` on the old computer: the
relay itself always answers.

Instant messages, chat and mail take the same encrypted way. The server can read them, so tell people
whose server it is.

On the old computer, run the setup program again with `<relay address>` instead of
`<server address>`.
Do not open port 5190 to the internet; only 5191 is encrypted.

## Make it yours

Each file in `content` is a page: the first line is the title, the rest is the text. The
file name is the keyword, so `content/games.txt` opens with keyword `games`. Edits show up
without a restart. `welcome.txt` opens at sign-on.

## If something goes wrong

| What you see | Try |
|---|---|
| "AOL was unable to connect" at step 2 of sign-on | Is the server running? Does the setup program say that it answers? Is a firewall blocking the port? |
| Stuck at "Checking password", then disconnected | AOL is not prepared: run the setup program (step 4) |
| The setup program says "Close AOL" but it is closed | On newer Windows, right-click the program and choose Run as administrator |
| "do not match an account" | Check `python accounts.py list`. After 10 wrong tries a name is refused for 15 minutes |
| Signed on, but no Buddy List and Send does nothing | Wait 10 seconds. Then look in the newest file in `captures` for "no messaging"; restart the old computer and sign on again |
| AOL freezes after the server was stopped | End AOL with Ctrl+Alt+Del and open it again |

`captures` holds a log of each connection, without passwords. It does include keywords and
anything else typed, so look through it before sharing it.
