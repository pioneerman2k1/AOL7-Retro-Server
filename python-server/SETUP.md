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

It asks for a password (6 to 32 characters). Repeat for each person. People cannot
sign up by themselves. `python accounts.py list` shows the names; `password` and
`remove` change or delete one.

## 3. Start the server

    python server.py --host <server address>

Leave it running. If a firewall asks, allow private networks only. The server uses
TCP port 5190.

## 4. Prepare AOL 7.0 (once per old computer)

**Turn off its security handshake.** AOL 7.0 only trusts AOL's own servers, so one byte
in one of its files has to change:

1. Close AOL. Find `tool\sec.cct` in AOL's folder, usually `C:\Program Files\America Online 7.0`
   (US) or `C:\Program Files\AOL 7.0` (UK). Copy it to the computer with Python, and keep a
   spare copy.
2. Run `python patch_client.py <path to the copied sec.cct>`. Add `--check` to only look.
3. Copy the changed file back over the original.

The tool finds the right byte by itself, and changes nothing if it is not certain. AOL
7.0 revisions 4114.540 (UK) and 4114.566 (US) have been tested with the server. Other 7.0
builds are experimental: if the tool says "not tested yet", please report whether sign-on
works. The About item in the Help menu shows the revision.

**Point AOL at your server.** On the old computer, create a file named `hosts` with no
extension in `C:\WINDOWS` (or add to the one there), containing:

    <server address>    AmericaOnline.aol.com

Check it with `ping AmericaOnline.aol.com` in an MS-DOS window: it should show your
server's address.

## 5. Sign on

1. In AOL, choose **Existing Member** as the screen name and **ISP/LAN Connection** as
   the location, then **Sign On**.
2. Enter the screen name and password from step 2.

The Welcome window opens. Press Ctrl+K and type `help` for the list of pages.

**Messages and buddies.** The Buddy List opens a few seconds after sign-on. Click
**Setup** there to add people, or press Ctrl+I to write an instant message. Both people
need an account on your server and must be signed on. Lists are kept in the `buddies`
folder; the text of messages is never saved.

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

Instant messages take the same encrypted way. The server can read them, so tell people
whose server it is.

In the old computer's `hosts` file, use `<relay address>` instead of `<server address>`.
Do not open port 5190 to the internet; only 5191 is encrypted.

## Make it yours

Each file in `content` is a page: the first line is the title, the rest is the text. The
file name is the keyword, so `content/games.txt` opens with keyword `games`. Edits show up
without a restart. `welcome.txt` opens at sign-on.

## If something goes wrong

| What you see | Try |
|---|---|
| "AOL was unable to connect" at step 2 of sign-on | Is the server running? Does the ping above show the right address? Is a firewall blocking the port? |
| Stuck at "Checking password", then disconnected | `sec.cct` on the old computer is not the patched one |
| "do not match an account" | Check `python accounts.py list`. After 10 wrong tries a name is refused for 15 minutes |
| Signed on, but no Buddy List and Send does nothing | Wait 10 seconds. Then look in the newest file in `captures` for "no messaging"; restart the old computer and sign on again |
| AOL freezes after the server was stopped | End AOL with Ctrl+Alt+Del and open it again |

`captures` holds a log of each connection, without passwords. It does include keywords and
anything else typed, so look through it before sharing it.
