# 0021 — Just me or a team: Personal mode

Date: 2026-12-08. Status: accepted, and built on 10 December 2026. It
follows ADR 0020: Personal and Team are one edition, one release and one
install command, and the person chooses on the first page after installing.

## Context

Most people who try Keybash first are one person with a few servers: a home
lab, a small business, a freelancer. Today they meet everything a team needs
at once: People, Requests, approvers, Needs approval, Sessions, and "Who
signs in with it?" on every account, where the only choice is themselves.
All of it works, but none of it is for them yet, and it makes a simple tool
look hard.

A separate, lighter build would split the code, the tests and the releases,
and moving from it to a team would need a migration. ADR 0020 rules that out.

## Decision

### One question, once

- **When:** after the first administrator has set up their phone and saved
  their recovery codes, the next page asks **Who will use this Keybash?**
  - **Just me:** Personal mode.
  - **A team:** what Keybash shows today.
- **Both answers keep every security rule:** the phone, recovery codes,
  Activity, backups, updates and signed releases are the same.
- **Skipping:** the page cannot be skipped. The question has no default, so
  nobody ends up in a mode they did not choose. It shows alone, like the
  phone's setup, whatever address is opened.
- **Recorded:** Activity records the choice (`mode-chosen`, with `personal`
  or `team`).
- **Who is asked:** a copy set up by this version. Setup writes the record
  `ask` with the first administrator, in the same transaction. A copy from
  before has no record and is not asked (see Storage).
- **No fresh factor for the answer:** it comes straight after the phone is
  set up, and changes only the pages.
- **The API:** `POST /api/mode/choose {"mode": "personal"|"team"}`, from
  `ask` only; 409 once answered.

### Personal mode is a view

- **What it hides:** the menu leaves out People, Requests and Sessions, and
  their addresses open Your servers. An account's page leaves out its
  approval rule (who needs approval, the longest time and who answers), and
  Make a rule. A rule still set from a team shows, so it can be lifted.
- **What it keeps:** Your servers, Files, Servers, Accounts, Activity,
  Backups, Installation and Your account, unchanged.
- **New accounts:** in Personal mode, a new account puts its administrator
  on it at once. The sheet says so in a line ("You sign in with it"), in
  place of the list of people.
- **The gateway does not change:** every check, limit and record is the same
  in both modes, and every API stays. The mode changes only what the pages
  show. Nothing is refused or allowed because of it, except the way back to
  just me below.
- **Who is told:** only administrators, in `/api/session` and on
  Installation (`/api/installation`, with how many other people have an
  account). Other roles' pages are the same in both modes.

### Moving between the two

- **To a team:** Installation has **Use with a team**. It shows the team pages
  at once and changes no data. Inviting someone needs it first.
- **Back to just me** (the maintainer's rule of 9 December 2026): allowed
  only when the administrator is the only person left. Every other person
  must be deleted, not just blocked, and no invite may wait. Then nobody's
  access can be hidden from the administrator.
  - **While others remain,** the gateway refuses (409, nothing recorded).
  - **On the page,** the button is disabled. A card in the same style as
    the other Installation cards says why and what to do: how many people
    still have an account here, "Delete them on People first: then you can
    go back to just me", with a link to People.
  - **The gateway checks again** when the move is made. A person invited
    meanwhile refuses it.
- **Recording:** each move is recorded in Activity (`mode-changed`).
- **Fresh factor:** a move needs a factor proved within ten minutes, like
  other changes to the installation.
- **The API:** `POST /api/mode/change {"mode": "personal"|"team"}`. 428 asks
  for the code; 409 refuses the mode in use, a copy still asking, and just
  me while others remain.
- **A second person shows the team pages at once,** however they get an
  account: an invite (the page needs Use with a team first, but the API does
  not refuse one), or an account made at the server's console. The move is
  made in the transaction that makes the account, and recorded as
  `mode-changed` to `team`, by whoever invited, or by no one for the console.
  So Personal mode always means one person, and nobody's access is out of
  the administrator's sight. A second person added before the question is
  answered answers it: a team.

### Storage

- **The record:** the mode is one sealed record beside the other
  installation settings, like the backup schedule.
- **No record:** an installation from before this decision has no record, and
  shows as a team, exactly as today.
- **A record that cannot be read** also shows as a team: showing more pages
  is the safe side. Nothing is hidden on a guess. It is never overwritten: a
  move answers 503, and a backup's check refuses it, like every record.
- **Backups:** the record is carried by backups and restored with them.

## Consequences

- One person starts with a short menu and an account sheet without a list of
  people. When they need a second person, one button shows the rest, with
  nothing reinstalled or converted.
- Every test of the team pages keeps running unchanged, because Team is
  what Keybash is today. Personal mode adds its own browser stage.
- The website can promise the same install command for both (ADR 0020).

## Limits

- **Not a boundary:** Personal mode is a view. The only boundaries are the
  gateway's checks, and they are the same in both modes.
- **A personal installation is not safer for having fewer pages.** Approvers
  and Needs approval do not apply to one person. Someone who later adds
  people should look at them; Use with a team says so.

## Tests

`internal/identity/mode_test.go`: `TestTheModeIsAskedOnceAndReadSafely`,
`TestJustMeWaitsUntilNobodyElseRemains`,
`TestASecondPersonShowsTheTeamPages`,
`TestTheModeIsAViewForAdministratorsOnly` and
`TestTheModeIsBackedUpAndCheckedLikeEveryRecord`. In the browser,
`TestBrowserPersonalMode` (`web/personal-browser-test.mjs`), and the
question in `TestBrowserDurableCustody`. They cover:

- **Store:**
  - the record;
  - no record and a record that cannot be read count as a team;
  - going back to just me is refused, recording nothing, while any other
    person exists (active, blocked, an approver, an auditor) or an invite
    waits; it is allowed once they are deleted.
- **API:**
  - the choice is made once;
  - a move needs fresh proof and is recorded;
  - every team API answers the same in both modes.
- **Browser:**
  - the question after setup;
  - the short menu, and a new account that puts its administrator on it;
  - Use with a team, then an invite, and the way back refused while the
    invite waits, with the card that says how many people remain and links
    to People;
  - the way back allowed once the other people are deleted.
- **Sabotage, in both directions:**
  - a page hidden in Team mode;
  - a check skipped in Personal mode;
  - going back allowed with a second person, or with one only blocked;
  - an unreadable record taken as Personal.
