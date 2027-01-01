# Using Keybash

What each page is for, and what its words mean. The pages themselves say
only what you need to act; the reasons are here. Installing, the networks
servers may be in, and the commands for each server are in `INSTALL.md`.

- [Your servers](#your-servers)
- [Servers](#servers)
- [A server's page](#a-servers-page)
- [Accounts](#accounts)
- [An account's page](#an-accounts-page)
- [Files](#files)
- [Requests](#requests)
- [Sessions](#sessions)
- [Activity](#activity)
- [Backups](#backups)
- [Alerts](#alerts)
- [People](#people)
- [Installation](#installation)
- [Your account](#your-account)
- [How Keybash looks](#how-keybash-looks)

## Your servers

One card for each server account you are on. **Connect** opens it in its own
tab, and Keybash signs you in as that account. You never see its key or
password. Where an administrator allows file transfer, **Files** beside it
opens the server's folders, and the server is on the **Files** page too (see
[Files](#files)).

While a session opens, its tab shows the server's name and the way to it. The
point at the end of our name goes along that way to the server and comes back.
The way lights up while the page gets ready, and all of it is lit once Keybash
is reaching the server. When it takes longer than five seconds, the page says
what it is waiting for. On a slow network the first desktop takes longest, as its
page loads about 2.3 MB. The browser keeps that for the next ones.

If it cannot connect, the way and the server turn red, with the reason and
**Connect again** under them. Red is where the trouble is: when the point at
the end of our name is red and the server is not, Keybash itself did not open
the session, for example because too many are open.

When a session ends, whoever ended it, the point comes back to our name and
the server goes to sleep, with the reason and **Connect again** under them.
Nothing of the terminal or the desktop stays on the page. On a Files page the
folder stays to be read, greyed, and the same drawing stands small above it.

A connection can also be lost without a word, when a computer leaves its
network or a VPN goes down. After 15 seconds of silence the page says **No
answer** in amber. If the connection comes back soon, the session goes on where
it was. After a minute it is over on both sides, the server's session too, and
the page says that the connection to Keybash was lost. Here the point comes
back to our name in red, because the trouble is between you and Keybash and not
at the server. Until that minute has passed, the lost session still counts
towards how many a person may have open.

The server can be the one that goes: it loses its power, or its network. The
screen then stands still. After two and a half minutes without any answer from
it Keybash ends the session, and the page says that the remote side stopped
responding.

Who signs in with an account, administrators included, is chosen on its
server's page under **Servers**. An administrator sees a server here only
after putting themselves on one of its accounts.

A card's state:
- **Ready:** it opens.
- **Server changed:** the server shows a different certificate, so Keybash
  will not connect and sends it no password. Your administrator has to check
  it.
- **Unavailable:** it is outside the networks Keybash may reach, or its
  certificate has ended.
- **Not checked:** your administrator added this desktop without comparing it
  on its own screen.
- **Blocked:** an administrator blocked you on this account. It opens nothing
  until they unblock you.
- **Needs approval:** you are on this account but need approval for it: you
  reach it only for a time a request approved (below).
- **Waiting:** your request for it waits for an answer.

A card may also show when your access to it ends: **Until Thu 3 Dec, 18:00**,
in your own time, and in the last hour how many minutes are left. At that
moment its sessions end and the card goes.

An open terminal, desktop or Files shows the same on its bar, counted in
Keybash's own time, so a wrong clock on your device does not move it:
**Until 18:00**, then in the last hour **Ends in 23 min** in amber, and the
seconds in the last minute. Ten minutes before, it says when and asks you to
save your work, and it says so again in the last minute; the tab's title then
starts with the minutes left. When an administrator sets, moves or removes
the end while it is open, it says that too. A narrow screen shows the short
form, **10 min**, or the clock alone; its title has the whole moment.

A terminal's **−** and **+** make its text smaller or larger, from 80% to
200%, and the percentage between them sets 100% again. In the terminal,
**Ctrl+=**, **Ctrl+−** and **Ctrl+0** do the same. On a desktop they zoom it,
from 100% to 200%: with **Fit to window**, Windows gets a smaller screen,
shown larger and a little softer. There the keys stay with Windows, whose
programs have their own zoom. Both are kept with your account, so your next
terminal or desktop opens with them. A paste of up to 32 KiB goes in whole; a
longer one is refused, never cut short.

**Ctrl+V** pastes in a terminal (**⌘V** on a Mac), as **Ctrl+Shift+V** and
**Paste** do. A text of several lines is shown first, and sent when you say so.
Where its lines run one after another, **Ctrl+C** stops at once: the lines that
have not reached the server do not go there.
Control characters in it, which the server would take for keys, are taken out,
and the page says how many. A text with a character that draws nothing is shown
first too, with its number in place of it. Where a program wants Ctrl+V for itself, as vim
does to mark a block, press **Ctrl+Q**: it does the same there. (Firefox on
Linux closes itself on Ctrl+Q.)

**From a Mac**, ⌘ with A, C, F, V, X or Z does on a Windows desktop what Ctrl does
there, so copying and pasting work as you are used to. With any other key ⌘ is
the Windows key, and pressed alone it opens the Start menu. What the Mac or its
browser keeps for itself, such as ⌘Tab, ⌘W and ⌘Q, never reaches Windows. A key
goes by its place, so Windows' own keyboard language decides what it types, and
the right Option key is AltGr.

**On a phone or a tablet** a terminal has the keys its keyboard does not: a row
with **Esc**, **Tab**, **Ctrl** and the arrows, on top of the keyboard.
- **Ctrl** lights up and waits for the letter you type next: Ctrl, then C,
  stops a command. Pressed again it goes out. Ctrl, then V, is Paste.
- An arrow held down repeats, and Ctrl, then an arrow, steps a whole word.
- A finger moved over the terminal scrolls it, back through what was printed or
  in a program such as less.

With the phone on its side and its keyboard up, the bar makes room for the
lines and is back when the keyboard goes. An iPhone gives no page the full
screen, so **Full screen** is not on the bar there.

A desktop there has the whole screen as a touchpad, as a finger would cover what
it points at:
- One finger moves the pointer, and a tap clicks where the pointer is. Two taps
  are a double click, and a tap with two fingers is a right click.
- Two fingers up or down scroll. A pinch makes the picture larger, up to three
  times, and it then follows the pointer. Windows is not asked for anything, so
  this costs no time.
- To drag, tap twice and keep the finger down the second time. A ring shows when
  it has taken hold.
- **Keyboard** on the bar brings up the phone's own, with a row above it: **Esc**,
  **Tab**, **Ctrl**, **Alt**, the Windows key and the arrows. Ctrl and Alt light
  up and wait for what comes next, a key or a tap. The Windows key opens the
  Start menu; held down it waits too, as for Windows+R.
- Letters go to Windows as they are, whatever language its keyboard is set to.
  Several lines put in by the keyboard at once are shown first, as a paste is.
- **Ctrl+Alt+Del** is in the screen menu, with Smooth and Sharp.

Windows gets a screen in the phone's shape with more room than the phone has;
turn the phone and it gets the other shape. A mouse or a pen on a tablet points
for itself, as on a computer.

The page follows changes by itself: every 30 seconds while it is shown, when
you come back to its tab, and right after an end. Looking at it is not use: a
page left open keeps nobody signed in.

**Asking for access.** An administrator may let you ask for an account rather
than keep you on it (ADR 0019). Its servers then show here with **Ask for
access** where Connect would be, and the card says how many servers the
account signs in on: approval opens all of them.
- The sheet asks how long you need the access, up to the longest the account
  allows, and why, in a few words on one line. The approvers read your words
  and Activity keeps them: never type a password there.
- Asking gives you nothing yet. The card says **Waiting**, with **Withdraw**.
- Once an approver approves, the card shows **Connect** with its end. Your
  time is counted from the approval, not from the ask. At that end your
  sessions through it end and the card asks again.
- When they deny it, the card shows their reason for a day. You can ask
  again at once.
- A request nobody answers expires after 24 hours. You can have one waiting
  for each account and eight in all, and send twenty in an hour.
- When nobody but you could approve a request for an account, the card says
  so and offers no Ask: ask an administrator to name another approver.

When your administrator keeps servers in folders, your cards are grouped by
them. You see only the folders that hold servers you reach, and the others are
under **Other servers**. A click on a folder's name closes or opens it. Past
six servers, **Find** above the cards filters them as you type.

## Servers

Administrators add servers here; auditors read the page.

A server is reachable only inside the networks set on the Keybash server
(`--target-networks`, set at install or with `upgrade.sh`; see `INSTALL.md`).
Nobody reaches it, administrators included, until it has an account with
people on it, and each person signs in only as the accounts they are on.

Its identity (an SSH host key or an RDP certificate) is pinned when it is
added. If it changes, Keybash refuses the server until an administrator
compares the new one on the server's own screen and accepts it.

**Folders** (ADR 0017) keep many servers apart, for example "Production" and
"Finance".
- **Making them:** **New folder** makes one (administrators). Each folder has
  **Rename** and **Delete**. A name is up to 60 characters, and no two folders
  share one, whatever the case.
- **Adding straight into one:** **Add server** above the list has a
  **Folder** field, which starts at **No folder**. **Add one here** in an
  empty folder opens the sheet with that folder chosen.
- **Putting a server in one:** from its page, under **Settings**, **Folder**.
- **Deleting a folder:** its servers move under **Other servers** and lose
  nothing.
- **What they change:** only where servers show. Nobody's access changes, and
  no session ends.
- **Opening and closing:** a click on a folder's name. Your browser remembers
  which ones you closed.

**Find:** past six servers, a field above the list filters it as you type, by
server name, address, account or folder.

**Cards or List:** the switch beside Find lays the servers out. **Cards**, where
every account starts, gives each server a card with what it says at length.
**List** gives each a line in a table, for many servers: its name, address,
kind, accounts, state and **Edit**. On a narrow screen the kind goes first,
then the address and the state move under the name. Folders and Find work the
same in both, and the choice is kept with your account.

**Adding a server.** Choose Terminal (SSH) or Desktop (RDP), a name and, with
the picture at the start of the name field, the picture on its cards (a
desktop starts as Windows), then its IP address and port. Once there are
folders, **Folder** chooses where it shows, or no folder. The address must be
inside the networks this Keybash may reach; if it is not, Keybash says so and
names them. Keybash reads the server's identity, and you compare it on the
server's own console before it is added; `INSTALL.md` has the commands. Next
you add the account people sign in as.

A server's state:
- **Ready:** people on its accounts can connect.
- **Identity changed:** it shows a different host key or certificate, usually
  because Windows renewed its own. Nobody can connect until you check it. For a
  desktop, Keybash finds this within the hour and sends an [alert](#alerts).
- **Certificate ended:** nobody can connect until you check the certificate
  the server shows now.
- **Ending soon:** Windows renews it by itself; Keybash then asks you to check
  the new one.
- **Not checked:** it was added without comparing it on the server's own
  screen, so Keybash cannot be sure it is your server. **Check now** on its page
  compares it.
- **Not reachable:** it is outside the networks this Keybash may reach, or its
  identity cannot be used.

## A server's page

**Server identity** is what Keybash compares each time it connects: it
connects only while the server shows this identity.

**Accounts.** An account is one way in: its name on the
server, and a key or password that Keybash keeps (see
[Accounts](#accounts)). People sign in only as the accounts they are on, and
never see the key or password. A server may have up to 16 accounts.

Each card shows who signs in with it and, when it is on other servers too,
how many. **Edit** opens the account's own page, where everything about it
changes, on every server it is on at once (ADR 0018). A key whose line is
not on this server yet offers **Put the key on the server** here too.

- **Add account** offers two doors. **A new account** makes one on this
  server. **One you have** puts an account from other servers on this one as
  well: the same key, or the same password, typed again. Its people then
  reach this server too.
- **Take off** takes an account off this server only. Its sessions here end at
  once, and it stays on its other servers. For a key, take its line off this
  server too: a line left there would still accept the key.
- **Remove** shows instead on an account on this server alone, and removes it
  with its key or password.

**Settings**
- **Name and address,** changed with **Edit** (also beside the identity's
  check at the top): the name everyone who signs in to it sees, and where it
  is. A server whose IP address or port changed moves here and keeps its
  accounts, the people on them and its history:
  - Keybash first reads what answers at the new address. The identity pinned
    now moves at once.
  - A different one, for example after a reinstall, is compared as when adding
    a server: the SSH key on its console, or the line from a desktop's own
    screen. A desktop you added can also be taken without the check, and then
    shows **Not checked**.
  - Open sessions to it end, and people connect again.
  - A server at a DNS name, from the server file, does not move here: add it
    again at its new address.
- **Folder:** where it shows on the Servers page and on Your servers, or no
  folder. It changes nothing else.
- **What runs on it:** only the picture on its cards. Keybash connects the
  same way whatever it is.
- **File transfer** (SSH servers): **Off**, the default; **Download only**; or
  **Upload and download**. Everyone on the server's accounts then gets
  **Files** on their card and the server on their **Files** page. A change
  ends the server's open Files pages, not its terminals. Every file moved or
  changed is in [Activity](#activity).
- **Remove server:** open sessions to it end at once, and its accounts come off
  it. An account on no other server goes with it: its key is destroyed, or its
  password forgotten. [Backups](#backups) made before still hold them.

## Accounts

Administrators make and change accounts here; auditors read the page.

An account is a name people sign in to servers as, with the one key or
password Keybash keeps for it (ADR 0018). The same account can be on many
servers, for example `deploy` on every web server: everyone on it reaches all
of them, and a change to it, such as a new key, a new password, or who signs
in, holds on each at once. The page lists each account once, with where it is,
who signs in with it and, for a key, whether its line is on its servers.

- **Key kept by Keybash (safer):** Keybash makes the key, and nobody ever sees
  it. Put its line on each server once, with the command the page gives you,
  run as that account. Your own key, or the console, is only how you put the
  line there: Keybash never takes a key of your own, because copies of it
  live elsewhere and anyone holding one could sign in without Keybash.
  - **Not set up yet:** the key has not opened a session on any server.
  - **Set up on 1 of 3:** it has on some of them.
  - **Set up:** it has on every one.
  - **New key waiting:** a replacement waits beside the current key until you
    put its line on the servers and switch to it.
- **Password kept by Keybash:** the account's own password, typed once. Anyone
  who already knows it can still sign in without Keybash, so change it when
  one of them leaves: on the servers first, then here.
  - **Key waiting:** a key waits to replace the password until you switch to
    it.

**New account** asks for its name, a key or a password, the servers it goes
on and who signs in with it. The list of servers is grouped by folder, and a
folder's tick takes all of its servers that can have it. A server that cannot
says why, and stays unticked:
- it already has an account of that name, whatever the case;
- it is a desktop, which signs in with a password, not a key;
- it is a desktop, and none opens under that name;
- it holds 16 accounts already.

The name must already exist on each server. For a desktop, type it as Windows
takes it: `ali` for one of the server's own accounts, `CORP\ali` or
`ali@corp.example` for a domain's. A name with `ß`, `ı` or a few other rare
letters opens no desktop yet: give that person an account without them.

## An account's page

**Key** or **Password** at the top is how Keybash signs in as the account.
- **Replace key** makes a new key for all of its servers. The current one keeps
  working until you switch, so nobody is cut off.
- **Change password** takes the new one, typed once, after you changed it on
  the servers. Keybash uses it from the next session on; open sessions stay.
- **Use a password instead**, on a key account, takes the password the
  account has on its servers, the same on each. Keybash uses it from the next
  session on and destroys the key at once, with a new key waiting if there is
  one; open sessions stay. The key's line can then come off the servers.
- **Use a key instead**, on a password account on terminals alone, works like
  Replace key:
  - Keybash makes a key, which waits beside the password; the password keeps
    working, so nobody is cut off.
  - Put the key's line on the servers, then **Switch to the key**: Keybash
    forgets the password. **Keep the password** destroys the key instead.
  - While the key waits, the account goes on no desktop.

**Servers**: those it is on, each with its state there. **Key not set up** means its
line is not on that server yet, or has not opened a session there.
- **Add servers** puts it on more servers. A password account goes on only with
  its password typed again: Keybash compares it with the one it keeps and
  stores nothing new. Each wrong try is in [Activity](#activity); after five
  in an hour, Keybash compares no more for that account until the hour is
  out.
- **Take off** takes it off one server, as on that server's page.

**People**: those who sign in with it. **Change who** chooses them. They reach every
server it is on. Taking someone off ends their open sessions through it at
once. Each person ticked who is not on it yet comes with how they connect:
**Connects directly**, or **Needs approval** (ADR 0019). On an account with a
rule, the sheet starts at Needs approval.

**Block, or set an end.** Choose a person's name (ADR 0016):
- **Block** keeps them out of this account, on all of its servers, until you
  **Unblock** them. Their sessions through it end at once, and the page they
  were on says an administrator blocked them. They stay on the account, marked
  blocked, so everyone sees that they belong on it.
- **Access ends** sets when their access through this account ends. Pick a
  quick choice (in 1 hour, in 8 hours, the end of today, in 7 days) or a moment
  of your own, up to a year ahead, in your own time. At that moment their
  sessions through it end and Keybash takes them off it. **Remove end** keeps
  them on with no end.
- **How they connect** says Connects directly or Needs approval, and while a
  request's time runs, until when. **Require approval** asks first, then ends
  their sessions through it at once; from then on they ask. **Let connect
  directly** lets them in without asking: to keep someone out, take them off
  instead.

A person's name on the account says **needs approval**, or **approved until**
a time while one runs.

**The rule** sits at the foot of People (ADR 0019), under the names it is
about, and says what **Needs approval** means on this account: *Those marked
ask each time, for up to 1 day, approved by any approver.* Administrators
change the longest time or the approvers by clicking its word; **Delete rule**
lets everyone on it connect directly. With no rule, the line says everyone
here connects directly, and **Require approval** makes one. On **Accounts**, a
row with a rule says **Needs approval**. [Requests](#requests) lists every
rule as one sentence.

**Remove account** removes it from every server it is on. Open sessions
through it end at once, and a key is destroyed: take its line off those
servers too. The key or password leaves Keybash's database at once, but
[backups](#backups) made before still hold it. If somebody else may have such
a copy, take the line off the server, or change the password there.

Each change needs your phone if you have not confirmed with it in the last ten
minutes, and each one is in [Activity](#activity). A person's page has the
same, under **Access…** beside each account they are on.

## Files

**Files** in the menu lists each server whose files you may move, as a folder
in the server's colour with its picture on the front. Under it, in words, is
what the server allows: **Download files**, and either **Upload, make folders,
rename and delete** or **Upload is off on this server**. Until an
administrator turns on file transfer for one of your servers, the page says
so and how it is done. Auditors connect to no server, so they have no Files
page.

**Open Files**, or **Files** on a server's card under Your servers, opens one
folder of the server at a time in its own tab, as the account, starting in its
home folder. Keybash signs in exactly as for a terminal, and asks the server
for file transfer only: no shell is opened. The top of the tab names the
server with its picture and colour, the account, and what it allows.

- **Move around:** open a folder by its name; each part of the path at the top
  goes back to it, and the pencil beside it takes a typed path. Enter opens,
  Backspace goes up.
- **Download:** the arrow on a row, or a selection's **Download**. Each file is
  saved as it is: Keybash never opens or previews it. If a file ends before
  the size the server gave for it, the page says so and saves nothing.
- **Upload:** the **Upload** button, or drop files from your computer onto
  the folder. A name already there asks before it is replaced, each file by
  itself unless you choose the same answer for the rest. An upload goes
  to a hidden name first and takes its real name only when complete, so a
  cancelled one leaves nothing behind. Neither does one cut short by a
  closed tab or a lost network, as long as the server still answers.
  A file that changed on your computer after you chose it is not sent, and the
  page asks you to choose it again. Firefox does not tell a page of a change
  that leaves the file as long as it was: there it goes as it is now.
- **Replacing a file:** the one there stays until the new one is complete. The
  new one gets its permissions and group, so a private file stays private and
  a script still runs. If the server does not allow that, nothing is replaced
  and the page says so. Special rights (set-user-ID, access lists) are not
  carried over. If the server stops halfway, the page tells you to look for a
  name that begins with `.keybash-`: `.keybash-replaced-…` is the file that was
  there, and `.keybash-upload-…` the new one. Rename the one you want, and
  delete the other.
- **New folder**, **Rename** (F2) and **Delete** (only files and empty
  folders; of a link, only the link). Each asks in a sheet that names the
  folder it is about.
- What you chose stays in the folder where you chose it. You can open another
  folder while files move or are deleted; they still go to, come from or
  leave the first one.
- **Transfers** shows every file from the moment you chose it: its progress,
  speed and a cancel, and how it ended. A delete of several files shows there
  too, and can be stopped between two of them. One thing moves at a time; a
  folder you open waits only for the file that is moving now.
- A file is at most 2 GB each way, and a folder shows at most 10,000 names.
- **Disconnect** at the top ends this Files session, as it does a terminal's.
  If something is still moving, it asks first; then it cancels each transfer,
  so an unfinished upload is removed, and closes. The bar then offers
  **Connect again**, which opens a new session, where Disconnect was, and
  **Back to Files**, which returns to the Files page; why it ended shows at
  the top, above the folder, which stays in view, greyed, and answers nothing.

Your computer's side is your own: the browser's file chooser, the files you
drop, and your downloads folder. A page cannot look through your computer's
folders, and Keybash does not ask it to.

A name with hidden characters, such as one that reverses the text after it or
one that draws nothing, shows each of them as a small mark (for example
`U+202E`), and a name too long for its place is cut in the middle, not at its
end. So a name cannot pretend to be another kind of file. A name that is not text is listed but
offers no action.

**Download only** shows only opening folders and downloading. The account's
own rights on the server still decide what can be read or changed.

## Requests

This page shows what is open now, from the top:
- **Waiting:** requests for you to answer. The rail shows how many.
- **Active now:** who has which account through a request, with a bar of the
  time left and when it ends.
- **Approval rules:** the rules, one per account, for administrators and
  auditors.

Once answered, withdrawn, expired or ended, a request leaves this page.
[Activity](#activity) keeps each one for good, on its **Requests** tab: who
asked, who answered, and why. The foot of this page says so, and for
administrators and auditors, **Open in Activity** goes there.

Approvers and administrators answer requests; auditors see everything and
answer none. Approvers see the requests they may answer, and their own.

**Rules.** Someone is first put on an account, on its page. Each person on it
then either connects directly or needs approval. A rule says, in one sentence,
who on the account needs approval, for how long at most each time, and who
approves:

*carol needs approval for kbtest on Desk and Side, for up to 1 day each time,
approved by any approver.*

- **New rule** opens a sheet: choose the account, tick who on it needs
  approval, choose the longest time, and tick the approvers. The sentence at
  its top changes as you choose, and says what the people ticked will see.
  Choosing an account that has a rule starts from it.
- The sheet lists everyone on the account, those who connect directly too.
  Someone not on it is not listed: put them on first, with **Change who** on
  the account's page, where you can choose Needs approval.
- Ticking someone who connects directly asks first: saving stops their direct
  access at once and ends their sessions through it. **Cancel** leaves them as
  they are. Unticking someone shows, by name, who will connect without asking.
- A rule is the same for everyone on it, administrators and yourself
  included: they ask like anyone, connect only for the time approved, and
  never approve their own request. Lifting the mark lets them connect
  directly again, and Activity records who did it.
- Click a word of a rule to change that part: the people, the longest time
  (15 minutes to 7 days; 4 hours unless changed), or the approvers. An
  approved time running now keeps its end.
- The people who need approval see the account's servers on Your servers with
  **Ask for access**, and reach nothing until a request is approved, for the
  time it asked. Auditors are on no account, so they never ask.
- Approvers are chosen among the people with the Approver role, up to 16.
  With none ticked, every approver answers. Administrators always may.
- **Delete rule** lets everyone on it connect directly. They stay on the
  account, so the sheet names them first: to keep someone out, take them off
  instead. Requests waiting for it can no longer be approved.

**Requests.** A request is one person asking for one account, for a time.
Each row says who asks, the account, the servers it signs in on, for how
long, when, and why, in their words. While it waits, it also says who may
answer it besides the administrators: the approvers the account names, or
any approver.
- **Approve** opens a time from now for the time asked, or until their own end
  on the account if that comes first. Their card shows Connect. At the end
  their sessions through it end, and they stay on the account: their card
  says Ask for access again.
- **Deny** says no, with your reason if you give one. Their card shows it.
- **End now**, under Active now, closes the time at once and ends
  their sessions through it. They stay on the account and can ask again.
  Administrators can also block them, or take them off with **Change who**, on
  the account's page; blocking closes a running time too.

Each answer needs your phone if you have not confirmed with it in the last ten
minutes, and each is in [Activity](#activity), on its **Requests** tab.

Nobody answers their own request: yours shows here with **Withdraw**, for the
others to answer. An approver answers the accounts that name them as an
approver, and those that name none. An administrator answers any.

When something changed since the ask (the person was taken off the account,
came to connect directly, was blocked or deleted, or the account was
removed), answering is refused and the request closes: it no longer applies.

A request nobody answers expires after 24 hours. The person who asked sees a
denial, and its reason, on their card. The page shows the newest 60. The list
follows by itself every 30 seconds while it is shown.

An approver sees each request's account and servers, and no secret. Approving
reaches no server for them: they connect only through the accounts they are on
themselves.

## Sessions

Administrators and auditors see here every session open now: who, on which
server and account, a terminal, a desktop or Files, where they signed in from,
and since when. The list follows by itself every five seconds while the page is
shown. Looking at it is not use: a page left open keeps nobody signed in.

**End** is for administrators. It asks first, and it needs your phone if you
have not confirmed with it in the last ten minutes. The session closes at once,
and the person's page says **An administrator ended this session**. Activity
records who ended it, and the session's own end says why.

Ending a session takes nothing away: the person can open it again. To keep
them out, use **End and block** instead. It asks first like End. It ends the
session and blocks the person on that account in one step, until you unblock
them on the account's page. Their page then says **An administrator blocked
your access to this server**.

To keep them out of everything, block them on People.

## Activity

Administrators and auditors read here who did what, where and when, newest
first. Nobody can change or remove an entry here, and there is no other way to
in Keybash.

What is in it:
- **Signing in and out:** each sign-in and from which address, a recovery code
  used, a change confirmed, signing out, and being signed out when idle or
  after 8 hours. A sign-in or confirmation with a passkey names the passkey.
  Wrong passwords are counted, at most two entries per person and address
  every ten minutes, and so are refused passkeys. A name that is no account
  is never written: people sometimes type their password there.
- **Changes:** to people, roles, servers, their accounts and who is on them,
  and to one's own password, authenticator, recovery codes and passkeys.
- **Sessions:** a terminal, desktop or Files page opened, on which server and
  account, and how long it lasted and why it ended.
- **Command lines:** each line typed in a terminal, as the screen showed it
  when Enter was pressed. The terminal's bar shows **REC** with a red light
  that breathes while the terminal is connected; its title says what is
  recorded.
- **Files:** each download, upload, replace, new folder, rename and delete,
  with its path and size, also when the page was closed before the server
  answered. **Cut off** means it did not come to its end; a download then says
  how much of the file had gone out. **No answer came** means the server was
  asked and may have done it: look there.
- **The server's console:** an account added or recovered there, a new setup
  code, a restore.
- **Keybash itself:** when it started and when it was stopped. After a power cut
  or a crash the next start says so: sessions that were open then have no end
  here.

Keybash never writes into it the passwords, keys and codes it is given, what a
file holds, or a terminal's output. But a line is recorded as the screen shows
it, whatever is on it. So a key pasted into `cat > file`, or a password that is
part of a command, is in the record for a year, and administrators and auditors
can read it there. Send a key file through **Files** instead, and let a program
ask for a password: what the screen hides is not recorded.

How command lines are recorded:
- Keybash keeps a picture of the terminal's screen. When Enter is pressed, it
  waits until the screen shows what was typed, a second at most, and records
  the line (the prompt and what was typed) before the Enter reaches the server.
- What the screen hides is never recorded: a password typed at a prompt
  leaves only the prompt.
- Enter with nothing typed records nothing, unless a line stands there that the
  Enter before it fetched, as at the end of a search in the shell's history.
- Lines pasted together are recorded together when the shell holds them until
  Enter, as bash does; otherwise one by one.
- An entry says so when a line is **perhaps not whole** (the server's answer
  took too long), when lines of it **were not on the screen** (a paste taller
  than the terminal), and when it was **read once the shell had taken it**: it
  ran by another key than Enter, or as another line than was recorded.
- In a full-screen program such as an editor, a pager or top, the lines are
  not recorded, because they may be a file's contents. The record says how
  many times Enter was pressed there. **tmux** and **screen** are such programs
  too: of all that is typed inside them, only that count is left.
- One person's lines are recorded one by one while they have room in the
  record: about 3,000 ordinary lines at once, and 700 more each day. Lines past
  that are counted, and the record says how many, so that nobody can push out
  what others did.
- If Keybash cannot write a line, the Enter is not sent and the terminal ends.

It is a record of what was typed at a prompt, not of everything that ran. A
person with a shell can run what it does not show: a script, a program that
reads its own input, an editor opened from the prompt, or a key they changed
themselves in a shell other than bash and zsh. Desktops have no command
lines; their sessions are recorded with who, where and how long.

**Tabs** at the top choose what it shows: **Everything**, **Sign-ins**
(signing in and out; passwords, codes and passkeys), **Connections**
(sessions, command lines, files), **Requests**, **People**, **Servers**, and
**Keybash** (its starts and stops, the console and the record, its own
certificate, updates, backups, alerts). The three that hold several kinds offer each as a second row. **Show
only** narrows it further to one person, one server or one day; **Show
everything** clears every
choice; **Show older** goes further back. With one server chosen, the page says
which, and each line leaves its name out; a line about the server itself says
"this server".

The record keeps a year and about 90,000 entries (busy terminals use them
faster); when older ones leave, an entry says how many and up to when. If that
was less than 30 days ago, it says so and you get an alert.

Refused sign-ins, what people do on servers (files and command lines), and
everything else each have a place of their own in the record, so that many of
one do not push out the others. One person has a share of it, far more than a
day's work needs. Whoever fills theirs goes on working on servers, and what
they do there is **counted** instead of listed. Their further changes in
Keybash and new sessions are refused until there is room again, except signing
in, ending a session and blocking someone. The record says when that happens,
and you get an alert: look at what that person, or someone with their sign-in,
was doing, and block them on People if it was not them.

Each entry is chained to the one before it, and Keybash follows the chain at
every start and every day. If the file was changed outside Keybash, you get an
alert, and this page says so in red: whoever administers the server should
find out what happened.

What is older than a year leaves a little each day, so that a server whose
clock is wrong for a while loses next to nothing.

## Backups

Administrators only. Keybash makes a copy of everything it keeps: people,
servers, their accounts with their keys and passwords, settings and Activity.
Copies are made while Keybash runs: nobody is disconnected.

- **On a schedule:** every day, unless an administrator chooses every week,
  or off. After Keybash starts, a copy that is due is made within twenty
  minutes. **Back up now** makes one at once, at most once a minute. A new
  copy can replace the oldest, so, like every change, it asks for your phone
  if you have not confirmed with it in the last ten minutes.
- **Checked:** each copy is read back after it is written, and opened with
  this installation's key, before it counts. A copy that does not read back
  as it was written is removed. Until then it has a temporary name, so a
  copy cut short (the server stopped, the power cut) is never listed; the
  next start clears it away.
- **When something is damaged:** a part of the activity record, or somebody's
  chosen look, that cannot be read does not stop the copies; the page says
  that it was found. Anything else stops them: you get an alert, and the page
  says what it is. Check the server's disk then, and go back to the newest
  copy.
- **Kept:** the newest 14, unless you choose 7, 30 or 90. Older ones are
  removed only after a new one is made, checked and recorded. A copy holds what
  was there when it was made: an account removed since is still in it.
- **Where:** in `/var/lib/keybash/backups` on the server; the page shows the
  folder. Keybash always leaves 512 MB free on that disk, so it can go on
  recording: it makes no copy that would leave less.
- **Recorded:** every copy made, failed, downloaded, and every schedule
  change, in Activity under Keybash, Backups. A copy that cannot be recorded is not
  kept.

The card at the top says how the last copy went. When it failed, it says why,
administrators see a line on Your servers, and Backups is marked in the
menu.

**Keep one elsewhere.** A copy on this server is lost with its disk. Now and
then, press **Download** on a copy and keep the file on another disk, or at
another site. Downloading asks for your phone if you have not confirmed with
it in the last ten minutes, and Activity records who downloaded which copy.

**What opens a copy:** only this installation's recovery code (`KB1-…`),
printed when Keybash was installed. Keep it apart from the server and from
the copies. Without it no copy can be opened, by anyone.

**Restoring** is one option of the installer, `--restore`, on a new server or on
the same one: `BACKUP-RESTORE.md`, under "Restoring a copy". It asks for the
recovery code and shows a setup code for each person. Everyone signs in with
the password they had, sets up their phone again, and adds their passkeys
again.

## Alerts

Administrators only. Keybash sends a short message by Telegram, by e-mail or
both when something needs you: a sign of a stolen password, a request for
access waiting, a failed backup. Activity, behind sign-in, holds the details.

**What is sent,** in three groups, each with its own switch. All three are
on once a channel is set up:
- **Security:** the right password of someone who uses Passkeys only was
  refused; five wrong codes or more in a row followed a right password, so
  someone may know it; a passkey's counter went back, which suggests a copy;
  ten refused sign-ins or more in ten minutes, for one person from one
  address; a session ended because a server showed another identity; a
  desktop's server shows a different certificate, usually because Windows
  renewed it, and nobody can connect until you check it on Servers;
  someone became an administrator (invited as one, or made one); an account recovered on the console; a backup restored;
  one person did more than Activity keeps of one person; entries less than 30
  days old are leaving Activity, or left before Keybash read them for alerts;
  Activity is not whole: something was taken out of it or changed outside
  Keybash, or does not read.
- **Requests:** a request for access waits for an answer. In Just me nobody
  asks, so the page leaves this group out.
- **Health:** a session did not start because of a fault in Keybash itself,
  not in the server; a backup failed; a release list did not verify with the
  release key ("Do not update"); a newer signed release is out, found by the
  daily check on [Installation](#installation) when it is on; the certificate
  accepted for a desktop's server has ended; Keybash's own
  certificate ends in a month, a week or a day, or has ended, or a new one was
  not taken.

A change of the alerts themselves is always sent, whatever the switches say.
Nothing else is: not ordinary sign-ins, sessions, commands or files.

**What a message says:** the kind of event, how many, when, and a link to the
page that shows it, in fixed sentences. For example:

```text
Keybash (keybash.example.com): a request for access waits for an answer. 2 since 14:02 UTC.
Open: https://keybash.example.com/requests
```

It never carries a person's name, a server's or an account's name, an
address, a reason someone typed or a command. A message passes through a
mail server, and through Telegram's computers: what it reveals is this copy's
name, in the link, and that Keybash runs there. Times are the server's.

**When:**
- What happens within a minute comes in one message, so an alert arrives a
  minute or two after the event, and at most one message a minute. Refused
  sign-ins are counted for ten minutes first, so theirs can take eleven.
- A kind that goes on is told five times, a minute apart, then every quarter
  of an hour; the message says until when more may wait. One kind never holds
  back another.
- A message counts as sent when one channel took it. When none did, it is
  tried again after 1, 5, 15 and 60 minutes, then every hour, and at once
  when you save a channel or a test arrives; alerts more than a day old are
  dropped.
- Alerts start when the first channel is set up: nothing that happened before
  is sent. Keybash resumes where it stopped after a restart; only a stop right
  after a send can send that message twice.
- A stopped Keybash sends nothing, and so cannot say it is down. Watch it from
  outside for that.

**On the page:**
- Each channel's card says where alerts go, and is marked **On**, **Off** or
  **Last send failed**. **Set up** (then **Change**) opens its form. The bot
  token and the mail password are never shown again once saved: an empty
  field keeps the one saved. The mail password is kept only for its mail server,
  port and username; with another one of these the form asks for a password.
- **Send a test** sends a test message on that channel as saved, never what
  a form holds unsaved. One goes at a time, at most one every ten seconds and
  twenty in 24 hours, and the page says how it went.
- **Turn off** stops that channel and forgets its token or password. One last
  message there says that alerts were turned off, so whoever reads it does
  not take the silence for a quiet day. A channel that is changed says so too,
  where alerts went until then. If it cannot be reached, Keybash tries three
  times more within 21 minutes, and keeps the old token or password in memory
  until then.
- **Last sends** lists the newest 20, tests included, with what went wrong in
  fixed words. Keybash keeps them in memory: a restart forgets them.
- A channel whose last send was not delivered marks Alerts in the menu until
  a send on it is delivered, or it is turned off.

Saving a channel, turning one off and turning a group on or off ask for your
phone or a passkey each time, however lately you confirmed something else, so
a stolen session can neither send alerts elsewhere nor silence them. The
first channel asks only if you have not confirmed in the last ten minutes. An
authenticator code works once, so a second change right after the first
waits for the next one, up to half a minute. Activity records
each change and each test under Alerts, with who made it and which channel or
group, never a chat, an address or a secret.

Messages leave through a separate sender on this server, which reaches only
public addresses, and the gateway itself never connects out (`INSTALL.md`,
"Sending alerts"). So a mail server on a private network cannot be used.

### Telegram

Alerts go to one chat, group or channel, through a bot of your own:

1. In Telegram, open @BotFather, send `/newbot`, and choose a name. It gives
   you the bot's token, a number, a colon and a long code.
2. Add the bot where alerts should go: to a group as a member, or to a
   channel as an administrator allowed to post. For alerts to you alone, open
   the bot and press **Start**: a bot cannot write first.
3. Give Keybash the chat: a public channel's `@name`, or the chat's number.
   To find the number, open
   `https://api.telegram.org/bot<token>/getUpdates` in a private browser
   window, with your token after `bot`, and look for `"chat":{"id":` in what
   it shows. A group's or a channel's number is negative, often starting with
   `-100`. The address holds the token, so close the window afterwards.
4. Paste the chat and the token under **Set up**, save, and press **Send a
   test**.

When a test is refused, the page says whether Telegram refused the token or
the chat. "Telegram refused the chat" usually means the bot is not in it, or
may not post there.

### E-mail

Alerts go through a mail server for sending (SMTP submission), to one to ten
addresses.

- **Mail server and port:** its name, never an address, and port 587
  (STARTTLS) or 465 (TLS from the first byte). There is no other port and no
  plain mail: a server on 587 that does not offer STARTTLS is refused before
  anything is sent.
- **Its certificate** must verify for that name against the server's system
  authorities, as a browser's would.
- **Username and password:** what the mail server signs in with. Many mail
  providers want a password made for one app rather than your own; it is sent
  only over that TLS.
- **From:** the address the mail comes from, one the mail server lets this
  username send as.
- **To:** one to ten bare addresses, like `ops@example.com`, separated by
  commas, semicolons, spaces or lines.

The server's name must lead to a public address: one on the host's own or a
private network is refused, and the page says so.

## People

Each person signs in to Keybash with their own password and the authenticator
on their phone, or with their own passkeys where Keybash has a name. Nobody
else ever sees any of them: the list shows how many passkeys a person has,
and whether they use Passkeys only, and nothing else about them. They reach
servers only through the accounts an
administrator puts them on, and never see those accounts' keys or passwords.

Roles:
- **User:** connects to the servers an administrator puts them on.
- **Approver:** connects like a user, and approves or denies requests for
  access on [Requests](#requests).
- **Auditor:** sees the servers and who may use them. Reaches no server.
- **Administrator:** manages servers and people, and connects where they put
  themselves.

A change to a person (role, block, reset, delete, or the servers they sign in
to) ends their open sessions at once. Blocking someone here keeps them out of
Keybash altogether. To keep them out of one account only, block them there,
under **Access…** (see [An account's page](#an-accounts-page)). Inviting someone
and resetting access are described in `INSTALL.md`, under "Adding people".

## Installation

What this copy runs, and how to update it.

- **Server keys and passwords** are encrypted on this server under its own
  key. Nobody is ever shown them: they leave only to sign people in.
- **Sent to us:** nothing. This copy reports to no one.

### Keybash's own certificate

Administrators only. What browsers check before they open Keybash; servers and
sessions do not use it. The line runs from the day it began to the day it
ends, and the mark on it is today.

- **Valid:** nothing to do.
- **Ends in … days:** from a month before the end, or from the last quarter of
  a shorter certificate's life. Your servers says it too, and a dot stands on
  Installation in the menu. Replace it before that day.
- **Ended:** browsers warn, or do not open Keybash at all, until a new one is
  in its place.
- **Not valid yet:** by the server's clock its first day has not come. Look at
  that clock first (`INSTALL.md`, "The server's clock").

- **Being tried:** an administrator gave a new one less than a minute ago.

**To replace it,** choose **Replace**. It asks for a fresh code, and there are
two ways:

- **Ask your authority for one.** Keybash makes the private key, which never
  leaves the server, and a request. Copy or download the request, send it to
  your certificate authority, and come back when it answers: the request waits
  on the card. Then **Put the answer in place**.
- **A certificate and its private key** made elsewhere. Choose the files or
  paste them, in any order. Keybash finds which certificate the key belongs
  to. The key is kept sealed and never shown again.

Give the certificates between yours and your authority too, if it sent any:
without them many browsers do not know who signed it. The card says so when
Keybash has only the certificate itself; that is right when the authority your
devices trust signed it directly. A `.pfx` or `.p7b` file
has to be turned into PEM text first (`INSTALL.md`, "Keybash's own
certificate").

**Keybash tries it before it keeps it.** For a minute every new connection is
shown the new certificate, and your browser opens one. If it takes the
certificate, it stays. If it does not, the one from before is back by itself,
and nobody is locked out. Open sessions stay either way. Then open Keybash on
another device too when your own organization signed the certificate: a device
that does not know that authority would refuse it.

It can also be replaced on the server, by putting new files in place of the
two there. Keybash takes them within two minutes. The last one put in place,
here or there, is the one in use, so writing the server's files again is the
way back from one given here (`INSTALL.md`, "Keybash's own certificate"). A
job that writes them again every night, changed or not, therefore takes back
one given here the same night: let it write only what is new. When
the one given here ends and the server's is still valid, Keybash changes to it
by itself. When new files are not right, the card says why, and Keybash goes on
with the certificate it has.

Activity records who asked for, gave or deleted what, each certificate that
was taken, was not taken or did not stay, and each warning, under Keybash,
Certificate.

### Who uses it

Right after setting up the phone, the first administrator answers one
question: **Who will use this Keybash?** Nothing is picked for you.

- **Just me:** People, Requests and Sessions stay out of the menu. A new
  account is yours at once ("You sign in with it"), and an account's page
  offers no approval rule: there is nobody else to approve.
- **A team:** every page, as for several people.

Either way every rule is the same: the phone, recovery codes, Activity,
backups and updates. Only the pages differ.

- **Use with a team** shows the team pages at once and changes nothing
  else. Invite people on People after that. When they join, decide on each
  account who connects directly and who needs approval.
- **Back to just me** works only while you are the only person here. Delete
  everyone else on People first, invites that wait included: blocking is not
  enough. Until then the card says how many remain.
- **Someone added another way,** at the server's console, shows the team
  pages at once, so nobody's access is hidden from you.

A move asks for your authentication code if you have not entered one in the
last ten minutes; the first answer never does. Activity records each, under
People.

### Signed releases

Administrators only. Keybash asks GitHub for the latest release only when you
press **Check now**, or once a day if you turn on **Check daily**.

- **The request** carries nothing about this installation: GitHub sees the
  server's address and that it asked. It is made by a separate checker on the
  server, which holds none of Keybash's data and cannot reach your servers or
  anything else on your network.
- **What counts.** Keybash believes a release only if its list of files is
  signed with the release key built into this copy. The mark beside the
  title says what the last check found:
  - **Up to date**, or **vX.Y.Z available**, with a dot on Installation in
    the menu and a line on Your servers;
  - **No release yet**: none is published; update from your checkout;
  - **Check failed**: the line under it says why. "github.com could not be
    resolved" means the server's DNS is on its own network, which the checker
    may not reach; it needs systemd-resolved or a public DNS server;
  - **Do not update**: what GitHub served does not verify with the key. Do
    not update until a check verifies again. Activity records it.
- **Check now** runs at most once a minute. **Check daily** is off until an
  administrator turns it on; turning it on or off asks for your phone, and
  Activity records who did it.
- **Do not go back** in red: the latest release GitHub names is older than the
  one you run. A newer one was taken down, or somebody changed what is latest.
  The page gives no steps for it.
- What a check found is forgotten when Keybash restarts, until the next one.

### Update

Updating stops Keybash for a moment, so open sessions close. Settings, people,
servers and their accounts stay. The previous version is copied to
`/var/backups/keybash` first and put back by itself if the new one does not
start. The update goes on when the terminal you started it from closes, even one
opened in Keybash. If the Keybash server itself went down during an update, run
the same command again. The page names the version this copy runs: a release's name, or
"Built from source".

- **From a signed release** (the default for a copy that runs one): two
  commands for the release a check found. The first downloads it, checks its
  signature with the key this copy carries, checks every file and unpacks it,
  and stops at the first thing that fails. The second, as root, runs that
  release's own `upgrade.sh`.
- **From your source checkout**: pull, build, then `upgrade.sh`. This trusts
  the code GitHub serves over HTTPS.

`INSTALL.md` has the steps, under "Upgrading", and `VERIFY.md` checks a
release by hand.

## Your account

- **Password:** the one you sign in to Keybash with. Changing it closes all
  your open sessions.
- **Authenticator:** the 6-digit code on your phone. Replace it when you
  change phones: the old one keeps working until the new one is confirmed.
  When Keybash asks for the code, type it at once: it goes by itself as the
  sixth digit arrives. **Use a recovery code** under the boxes takes one of
  those instead.
- **When a right code is refused:** the 6-digit code follows the time, and
  Keybash checks it against the Keybash server's clock, one 30-second step
  either way. When such a code is refused and the Keybash server's clock
  differs from your device's by 30 seconds or more, the refusal says by how
  much and which way. If your device's time is right, an administrator sets
  the Keybash server's clock (`INSTALL.md`, "The server's clock"). A recovery
  code does not follow the time, but works only once.
- **When it says "Too many attempts":** sign-ins are limited to a few a minute,
  so that nobody can guess passwords. A browser you signed in with in the last
  30 days has its own five, so other people's wrong tries do not make you wait
  there. In a new browser they can, when you share an address with them, as
  behind some VPNs. Try again in a minute. A new password or a new phone makes your
  other browsers new ones too.
- **When it says "Too many wrong codes":** after the fifth wrong code in a row
  the next one waits a minute, and each one after that twice as long, up to a
  day. That stops someone who knows a password from guessing the code. A
  browser you signed in with in the last 30 days does not wait for anybody
  else's wrong codes, and a recovery code never waits. If the wrong codes were
  not yours, someone knows your password: sign in from such a browser or with a
  recovery code, and change it. If you cannot, an administrator makes you a
  password code on [People](#people), under **Reset access**. That one works no
  more after five wrong authentication codes beside it.
- **When it says "This browser keeps no site data":** Keybash keeps a key of its
  own in your browser beside the cookie, so that another program at the same
  address cannot use your sign-in. Allow cookies and site data for Keybash's
  address, then reload the page.
- **Recovery codes:** one-time codes for signing in when your phone is lost.
  Making new ones stops the old ones at once. The page stays on the new ones
  until you say that you saved them.
- **It asks each time:** new recovery codes, another phone and a passkey each
  need your code or a passkey for that change alone, however lately you
  confirmed something else. Each would let whoever makes it sign in as you, so
  a session left open must not be enough. An authenticator code works once: for
  a second change, wait for the next code.
- **Passkeys:** where browsers reach Keybash by a name, a passkey signs you
  in with your fingerprint, face or device PIN, in place of your password and
  code. Your browser or password manager makes and keeps it.
  - **Add a passkey** asks for a name ("Work laptop") and then your browser.
    You may have ten. The list says which are **Synced** (your password
    manager keeps them on all your devices) and which stay on **This device
    only**, when each was added and last used.
  - **Signing in:** **Sign in with a passkey** under the password, or pick
    one from the list your browser opens in the username field.
  - **Confirming a change:** when Keybash asks for the code again, **Use a
    passkey** does the same.
  - **Remove** a passkey you no longer have, such as one on a lost laptop.
    That also signs you out everywhere else; this page stays signed in.
  - Your password and authenticator keep working beside them. Under an
    address, the card says why there are none.
- **Passkeys only:** with two passkeys or more, **Turn on** under them, and
  confirm with one. From then on only your passkeys sign you in and confirm
  changes. A passkey works only for this Keybash's own name, so a fake
  sign-in page cannot use it, and your password and authenticator, which a
  fake page could ask for, stop signing you in. They stay stored for when
  you turn it off.
  - Turning it on signs you out everywhere else.
  - While it is on, you keep at least two passkeys: add another before you
    remove one, or turn it off first.
  - **Turn off** needs a passkey too. Your password and authenticator then
    sign you in again.
  - Lost every passkey: an administrator's **Reset access → Their
    authenticator** removes them and turns Passkeys only off, and you set up
    a new authenticator with the code they give you. The last administrator
    does this on the server's console (`INSTALL.md`, "Adding people").

## How Keybash looks

The three buttons at the top right choose the colours. **System**, where
every account starts, follows your computer's light or dark setting;
**Light** and **Dark** stay as you chose. On a phone they are in the menu,
with their names. The choice is kept with your account on the Keybash server
and reaches every page: the workspace, the terminal and desktop pages, and
the sign-in page, which takes it from a copy the server leaves in your
browser. A browser where you have not signed in yet, or where someone who
uses System signed in last, shows the sign-in page in the computer's own
colours.

The button at the end of the menu's **Workspace** caption folds the menu to
its icons, and opens it again. That choice is kept with your account too, as
is Cards or List on the Servers page.
