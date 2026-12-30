# Set up your own server

What you need:

- **A server:** any computer that runs Python 3.10 or newer. Nothing else to install.
- **An AOL 7.0 computer:** a Windows 98 (or similar) PC or virtual machine with AOL 7.0
  installed. You supply your own copy of AOL; it is not included here.

Replace anything in `<angle brackets>` with your own details.

| Placeholder | Meaning | Example |
|---|---|---|
| `<server address>` | IP address of the computer running the server | `192.0.2.10` |
| `<relay address>` | IP address of the PC running `relay.py`, if you use it (step 6) | `192.0.2.20` |
| `<screen name>` | 3 to 16 letters, numbers or spaces | `Retro Fan` |

On Windows, type `python`. On Mac and Linux it may be `python3`.

## 1. Get the files

Download this repository and open a terminal in its `python-server` folder.

## 2. Create an account

    python accounts.py add "<screen name>"

It asks for a password (6 to 16 characters, as many as AOL's own box holds). Repeat for each person. `python accounts.py list` shows the names; `password` and
`remove` change or delete one. `remove` also erases the mailbox, buddy list, profile, favorites, calendar and messages on the boards, after asking you to
type the name again, so the next person with that name starts fresh. Do it while the member is signed off.
If you start the server with other places for these files, give `accounts.py` the same `--mail`, `--buddies` and `--boards`.

A new member finds a first mail, so AOL says "You've Got Mail" at the first sign-on. Its words are in `welcomemail.txt`: the first line is the
subject, `{name}` becomes the screen name. Change it as you like before you create accounts; if the file is empty, no mail is sent.

**People can also create their own screen name.** AOL's form for screen name and password (choose **New User** or **Existing Member** to get
there) has the button **Create a Screen Name**. Guest works too, but AOL gives guests no Favorites and no away messages of their own until
they sign off and choose their name in the list. The button is there unless you turn it off, so everybody who can reach your server can join it.
`--no-sign-up` turns it off. With `--invitation-code CODE` only people who know the code can join.
One internet address can create 3 names a day, all together 50, and after 10 wrong codes it has to wait a day. The counts start again when
the server does. Members who come through your own `relay.py` share one address. New names have no limit for kids or teens until you set one.

## 3. Start the server

    python server.py --host <server address>

Leave it running. If a firewall asks, allow private networks only. The server uses
TCP port 5190.

## 4. Prepare AOL 7.0 (once per old computer)

AOL 7.0 only trusts AOL's own servers, so it needs two small changes: its security
handshake turned off (one byte in one of its files), and your server's address in place of
AOL's. A small program does both, on the old computer itself.

**Get the program.** It is `setup-tool/aol7patch.exe`, a single small file that also runs on Windows 98. If you
give it to others, add `licenses.txt`. To save people typing, put a text file named `server.txt` with only your
server's address in it next to the program (or several, one per line, first choice first).

To build it yourself instead, run `setup-tool\build.bat` on a Windows PC with [LLVM](https://llvm.org), Python, git and
Visual Studio's C++ tools. The first time it fetches the encryption libraries.

**Run it.** Copy it to the old computer, by CD, floppy or network, close AOL and start it.

1. Choose **English** or **Deutsch**. It starts in English. The choice is kept for the messages of **Start AOL** as well, and does not
   depend on the language of AOL itself. To change it later, run the program again, choose, and click **Set up**.
   Then it finds AOL by itself. If not, click **Browse**.
2. Type `<server address>`. With **Dial-up modem sounds** ticked, as it is at first, AOL acts
   out a phone call, with sound, each time it signs on. No modem or phone line is used. Take the tick out to sign on
   20 seconds faster.
3. Click **Set up**.
4. It says whether your server answers.

**More than one server.** Add each address and put them in order with **Up** and **Down**.
**Start AOL** on the desktop then uses the first one that answers, and says so if that is not
your first choice. Always start AOL with it; if a server stops while you are signed on, close
AOL and start it again. Each server has its own accounts, buddy lists and chat rooms, so you
need an account on every one. Only add servers you trust: they see your password there and
your messages. Use a different password on each.

To add or remove the sounds later, run it again with the box ticked or empty.

**Start AOL replaces AOL's own icons** if you have a certificate (section 6) or more than one server, because those start AOL without the
encryption and signing on then fails. Set up does that on the desktop, in the Start menu and in Quick Launch. The AOL icon beside the clock
disappears after the next restart. It also takes away the icons on the desktop of
Windows 98 that offer to install an old AOL. The old icons wait in the folder `aol7icons` in AOL's folder.

**Undo** puts AOL's files and icons back exactly and removes the addresses, the shortcut and the sounds. The `hosts` file as it was
the first time is kept as `hosts.old`.

AOL 7.0 revisions 4114.540 (UK), 4114.566 (US) and 4114.68a (Canada) and the German AOL 7.0 of July 2002 have been tested with the server. If the
program says your version was not tried yet, please report whether sign-on works. The About
item in the Help menu shows the revision.

### By hand instead

1. Close AOL. Find `tool\sec.cct` in AOL's folder, usually `C:\Program Files\America Online 7.0`
   (US) or `C:\Program Files\AOL 7.0` (UK, Canada and Germany). Copy it to the computer with Python, and keep a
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
   the location, then **Sign On**. If the list of locations is empty, as in the Canadian version, click
   **Setup**, **Expert Setup**, choose **TCP/IP: LAN or ISP** and click **Next** twice.
   If AOL offers to install its media player files the first time, choose **Yes** and wait a few minutes.
2. Enter the screen name and password from step 2. From the next sign-on, the name is in
   AOL's own list with a password box below it. AOL may offer to store the password on
   that PC; Cancel skips it.

The Welcome window opens. Press Ctrl+K and type `help` for the list of pages.

**Keywords.** `keywords` lists the web sites and channels: `nick`, `espn`, `shopping`, `radio`, `quotes`, `kids`, `games` and
several hundred more. Sites open as they were in 2001 (see "The web" below). They are in `keywords.txt`; add your own there, no restart needed.
Not every address in it was checked against saved pages, so a few may lead nowhere.

**Parental controls.** `python accounts.py limit NAME kids` limits a child's account to the sites under Kids and
Learning, without chat rooms, message boards or mail from the internet. `limit NAME teen` only keeps a member out of rooms that other members open,
private ones included; the Lobby and Slingo stay open. `limit NAME none` removes a limit. Changes count from the next sign-on.

**Messages and buddies.** The Buddy List opens a few seconds after sign-on. Click
**Setup** there to add people, or press Ctrl+I to write an instant message. Both people
need an account on your server and must be signed on. Lists are kept in the `buddies`
folder; the text of instant messages is never saved. **Setup**, then **Preferences**
(**Settings** in the UK build), then **Instant Messages** has icons that others see when you write to them.

**Buddy Chat** in the Buddy List invites people to a private room, which only they can enter and
which is not in the list of rooms. Whoever opened it has an **Eject** button there; the person removed can only come back
if the owner invites them again. With encryption (section 6) the server cannot read what is said there.

**How many members.** At most 300 connections at a time, one for each member who is signed on. Whoever comes after that is
disconnected and can try again later. The limit is `MAX_CONNECTIONS` in `server.py`. It was tried with 200 at once, not with 300. Do not
raise it on Linux without also raising how many files the server may have open: each connection needs three, and the usual limit is 1024.

**A chat bot.** Start the server with `--bot`, and a buddy called CleverKid is always online (`--bot NAME` picks another name, which
no member may have). New members find it in their Buddy List
at their first sign-on and can remove it; others can add it, or just write to it: small talk, hangman, trivia, jokes, sums. `home` lists what it does.
It behaves like the bots people chatted with in 2001, but only follows rules: it uses no AI service and sends nothing anywhere.
Messages to and from it are encrypted on the way for members set up with encryption, but it runs on the server, so you could still read them, and it tells people so. The conversation is
not saved. What they ask it to remember, such as a name, is kept in `buddies` until they type `forget me`. With encryption
its key is in `bot.key`: keep that file, or members get a warning that its key has changed.

**Notify AOL** in an instant message window (US build) reports the writer to you, in `buddies/reports.txt`. The message
itself is not in it. The same link in a chat room lets a member write to you what happened there; it goes to the same file. `accounts.py` can remove an account.

**Address book.** AOL keeps it on each member's own computer. The server never sees it.

**Chat rooms.** Click **Chat**, or use keyword `chat`. Double-click a room, or type its name: Lobby is always
there, and a new name opens a new room that anyone on the server can see and enter. A room
ends when the last person leaves. What is said is not saved. `//roll` rolls two dice for all to see;
`//roll-dice3-sides20` rolls three with 20 sides (up to 15 dice and 999 sides); keyword `dice` explains it, and `lol online` lists chat shorthand. `{S welcome` plays that sound
for everyone in the room who has `welcome.wav` in their AOL folder. When the Lobby has 23 people, the next
one lands in "Lobby 2"; a member's own room just says it is full. **Chat Now**, a button and a keyword, goes to
a random room where people are. **Find** lists the rooms with your words in their names. Private rooms are never listed.

**Ignore**, under the list of people, hides what the chosen person says, for you only and until you sign off. Click it
again to undo it. To also stop instant messages, use **Setup**, **Preferences** (or **Settings**), **Privacy** in the Buddy List.

**Calendar.** Keyword `calendar`, or the Calendar button. A date can return every year, for birthdays. At sign-on, AOL shows what is on
for today and tomorrow. Calendars are kept in `favorites.json`, readable for you.

**Mail Controls.** Keyword `mailcontrols`: members choose screen names, addresses or whole places (`@example.com`) they want no mail from.
A member who is blocked gets a message saying so; mail from the internet is dropped.

**Pages to make your own.** The menus also lead to `conditions` (your rules), `aollive` (events you plan), `billing`, `guides` and
`referafriend` (the button in Sign On A Friend). Each is a file in `content`; read them before you invite people, `conditions` above all.

**Profiles.** Keyword `profile` opens a page to write one, up to 500 characters. Others see it when they double-click
your name in a chat room, or press Ctrl+G and type your name. It is kept in the `buddies` folder, and you can read it.

**Member Directory.** This entry in AOL's People menu, or keyword `member directory`, finds members by words in their screen names or
profiles, and shows who is online. Only members who wrote a profile are listed, never accounts limited to kids or teens, nor
people when one of the two has blocked the other. Kids' accounts cannot search.

**Message boards.** Keyword `boards`, or `games board` for one of them. A board has topics, and members add messages of up to 2,000
characters, which stay until they are deleted. A topic opens at the first message you have not read, and **Find New** lists all
topics with new ones. The boards are in `boards.txt`: change it as you like, no restart needed. Channels such as Games link to theirs.

**Create Poll** starts a subject with 2 to 8 choices: a double click on one votes, and each member has one vote, which can be changed. Others see only
the totals, but `boards.db` holds who voted for what. **Add Picture**, under your own message, opens a page in AOL's browser to choose a GIF or JPEG
of up to 200 KB. Each member can have 30.

Members can delete their own messages. You can delete any, also while the server runs:

    python boards.py list
    python boards.py show <topic number>
    python boards.py remove <message number>
    python boards.py remove-topic <topic number>
    python boards.py picture <message number>          saves its picture here, to look at it
    python boards.py remove-picture <message number>

Messages from people a member has blocked by name are hidden from that member. Kids' accounts cannot open the boards. A member can write
10 messages in 10 minutes. Everything is kept in `boards.db`, readable for you, with how far each member has read each topic.

**Slingo.** Keyword `slingo` opens a chat room for the game and a page on where to find it. The game is not included.

**Mail.** **Write** and **Read** use AOL's own mail windows. Mail goes to screen names on this
server, and can carry one file of up to 10 MB and ask for a return receipt. The mailbox flag goes up
when there is something new. Mail you have read moves to Old Mail when you sign off. **Unsend**
takes a message back while nobody has read it. A mailbox holds 500 messages.

Mail is kept in `mail.db`, next to the server, **readable by whoever runs the server** unless it was
encrypted (step 6). Tell your members so. Copy that file while the server is stopped to back it up.

**Mail to and from the internet.** Off unless you set it up: make a file `internet.json` as shown at the top of `internet.py`. It uses
a mailbox you have elsewhere, best one made only for this, with an app password. Only members you list can use it, with a daily limit,
because **what they send goes out in your name**. This mail is never encrypted from end to end, and the password is
stored readable in that file, so keep the file private. So far it was only tested with stand-ins for a provider, not a real one.

**The web.** On from the start, with pages from 2001. To change that, add one of these when you start the server:

- `--web 2001` (what you get without `--web`; other years work too): pages as the Internet Archive saved them around that year. They suit the old browser best;
  some pages or pictures are missing, and forms do not work. Where an ad is missing, another real one from 2001 is shown,
  if there is one of that size in `ads.txt`, else nothing.
- `--web off`: no web pages. Keywords for web sites then say so.
- `--web live`: today's web. For the addresses in `keywords.txt` a year is safer: some have changed owners since.
  The server handles modern encryption and leaves out what the old browser cannot
  use, but many sites will still look wrong or not work.

Click **Internet** (US) or **Web** (UK), or type an address at the top of the AOL window. Addresses start with `http://`,
also for secure sites, not `https://`; the server itself uses https where the site has it.

Pages are fetched by the server, so **web sites see your server's address, for everything your members open**.
If you do not trust your members with that, use `--web off`. Members cannot reach your own network through it.

**How private is it? Tell your members this:**

- Whoever runs the server **can see which pages they open and what is on them, also with the encryption of step 6**. That encrypts
  the way from the old computer to the server, but the server has to open each page to prepare it for the old browser.
  The encryption that keeps the server from reading mail and instant messages does not cover the web.
- With pages from a year, the Internet Archive sees each address asked for, coming from the server, not from the member.
  It does not learn the member's address or screen name.
- The server saves no list of who opened what, unless it was started with `--log`. Members have to take your word for that.
- Saved pages from a year are kept in the folder `webpages`, so they open faster the next time and the Internet Archive is asked less
  often. The files show that somebody opened a page and on which day, not who. The folder holds up to 500 MB, then the oldest go. You can
  delete it at any time, or choose another with `--web-pages FOLDER`. With `--web live` nothing is kept.
- Forms do not work on saved pages, so there is nowhere to sign in. With `--web live` there is: nobody should type
  the password of a real account there.

## 6. Encrypt it (needed beyond a network you trust)

AOL sends everything readable, passwords included. The setup program can encrypt it **on the
old computer itself**, so nothing readable ever leaves it.

**On the server,** make a certificate once (`openssl` comes with Git for Windows, Mac and
most Linux systems):

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=aol7 -keyout server.key -out server.crt

Start the server with it:

    python server.py --host <server address> --port 5191 --cert server.crt --key server.key

**For each person,** put `server.crt` in the same folder as `aol7patch.exe`. With several servers,
name each certificate after its server: `<server address>.crt`. **Never share `server.key`.** Give out the
certificate in a way you trust: it is how AOL's computer recognizes your server, and it accepts no other.

**On the old computer,** close AOL, run `aol7patch.exe` and click **Set up**. It says "Encrypted" when the
certificate was used. From then on always start AOL with **Start AOL** on the desktop: it does the
encryption, and ends when AOL is closed.

Only port 5191 is encrypted. Do not open port 5190 to the internet.

### Mail, messages and private rooms the server cannot read

People set up this way also get encrypted mail, instant messages and private chat rooms, with nothing to click. The words are
locked on the sender's computer and opened on the receiver's, and so are files attached to mail. Whoever runs the server
sees who writes to whom, when, and how much, but not the words, the files or their names.

- **Everyone needs it.** A message to someone who never signed on this way is refused, not sent readable. One
  from someone who does not have it starts with "Not encrypted".
- **Private rooms.** A room opened with **Buddy Chat** is encrypted if the person who opened it is set up this way, and then only others who are
  can enter. The first line in the room says whether it is. The server still sees who is there, when somebody writes, the name of the room and
  the text of the invitation. Rooms that anyone can enter, such as the Lobby, are not encrypted.
- **Away messages.** Only people on your Buddy List can read yours, and CleverKid cannot. Others see that you are away, and so
  does the server, but not the words. Both of you need the newest `aol7patch.exe`. AOL also answers instant messages with your
  away message: people who are not on your list get a general sentence instead. Your PC keeps its own record of whom you added, so
  the server cannot add anybody. Buddies you added on another computer do not count on this one, unless you copy the folder `mailkeys`.
  If a buddy's key changed, they can read it again once you have sent them a message and accepted the new key.
- **Same version.** Update the server first, then `aol7patch.exe` on every PC. An older one shows mail with an attached file from a newer one as
  "(Locked with another key)"; mail without a file works both ways. Fonts and colors in chat need the newest `aol7patch.exe`. With an older one people see and write plain text, and
  with the oldest, which encrypt only mail and instant messages, they cannot enter encrypted rooms.
- **Keep a copy of your key.** It is made at the first sign-on and kept in the folder `mailkeys` in AOL's folder.
  Without it, mail you received can never be read again, by anyone. Copy the folder to a floppy or CD, and
  to a new computer before the first sign-on there. Undo in the setup program leaves it alone.
- **Compare codes once.** A dishonest server could hand out a false key. `codes.txt` in `mailkeys` lists a code
  for you and everyone you have written to: read them to each other by phone. You are warned if a person's key changes later.

What it does not do:

- Mail to an internet address (with an @) leaves readable. One mail cannot go to both members and the internet.
- Chat rooms that anyone can enter, message boards, web pages, buddy lists and profiles are encrypted only on the way. The server can read them.
- Windows 98 cannot protect the key itself. Whoever uses or breaks into the old computer can read its mail and use its name.
- **It protects against a server that is read, not fully against one that was built to cheat.** The server makes the windows that AOL shows.
  A dishonest owner could change it to show a false window that looks like the real one, and whatever a member types there is theirs. A
  stolen disk, a curious owner or somebody who listens on the way gets nothing but locked words.
- The server can keep a message back, and the dates of mail are what it says they are.
- The first time you write to someone, their key is taken as the server gives it. Only comparing the codes shows whether it is right.
- Whoever steals your key can read your messages, old ones included, and can also pretend to you to be somebody else.
- Nobody outside this project has checked how messages are locked. It is built from well-known parts and was
  reviewed within the project, with tests that attack it (`test_attacks.py`), but do not trust your life to it.

### Without the setup program's encryption

`relay.py` does the encryption on a modern computer next to the old one instead. The stretch between the
two is readable, and so is mail on the server.

    python relay.py <server address> --cert server.crt --listen <relay address>

It also takes several servers, first choice first, and picks one at each sign-on. Give their certificates
in the same order:

    python relay.py <server address> <second server> --cert server.crt second.crt --listen <relay address>

On the old computer, run the setup program without a certificate beside it, with `<relay address>` as the only server.

## Make it yours

Each file in `content` is a page: the first line is the title, the rest is the text. The
file name is the keyword, so `content/games.txt` opens with keyword `games`. Edits show up
without a restart. In the text, `[words|keyword]` and `[words|http://address]` are links, and `*words*` are bold.
`{buttons: one, two}` chooses up to five keywords that get a button. `welcomekids.txt` is the same for screen names set to Kids. `welcome.txt` opens at sign-on: what is above `{headlines}` is
the large story, and `{buttons: ...}` is the band at the bottom. The headlines are the pages that `{buttons: ...}` in `news.txt` names. To change its pictures, replace the GIF files in `pictures` with
others of the same size, or edit `pictures/draw.py` and run it (needs Pillow); then restart the server.

Members with the German AOL see the page of the same name in `content/de` instead, if there is one. So if you change a page that
is also there, change both, or delete the German one.
Words in windows are in `german.py`.

**The German translation should be reviewed by a native speaker.** None has read it yet. Corrections are welcome: the pages are in
`content/de`, the words in windows in `german.py`, the words in pictures in `pictures/draw.py`, and what `aol7patch.exe` says in
`setup-tool/words.c`.

## If something goes wrong

| What you see | Try |
|---|---|
| "AOL was unable to connect" at step 2 of sign-on | Is the server running? Does the setup program say that it answers? Is a firewall blocking the port? |
| Stuck at "Checking password", then disconnected | AOL is not prepared: run the setup program (step 4) |
| The setup program says "Close AOL" but it is closed | On newer Windows, right-click the program and choose Run as administrator |
| "do not match an account" | Check `python accounts.py list`. After 10 wrong tries a name is refused for 15 minutes |
| Signed on, but no Buddy List and Send does nothing | Wait 10 seconds. If it stays that way, restart the old computer and sign on again |
| AOL freezes after the server was stopped | With encryption (step 6) AOL signs off by itself, after up to two minutes. Without it, end AOL with Ctrl+Alt+Del and open it again |

The server writes down nothing about who connects or what they do. To find a problem, start it with `--log`, repeat the
problem, stop it, and start it again without. The folder `captures` then holds a log of each connection, and a line for each
event is printed (on Linux the system may keep those: `journalctl`). There are no passwords and no text of mail, instant messages,
message boards or chat in it, but it shows who was on and when, who wrote to whom, keywords and
anything else typed. Look through it before sharing it, and delete it afterwards.

What the server always keeps: accounts, buddy lists, reports from Notify AOL, the message boards, and mail with its sender, receivers and time, which Status and Unsend need.
