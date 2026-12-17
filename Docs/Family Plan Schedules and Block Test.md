# Family Plan: sections, timed blocks and "Test my blocks"

## Sections

The Family Plan page is split into tabs, so each part is its own screen:

| Tab | What's there |
|---|---|
| 👧 Kids & hours | Which accounts are the kids, sign-in hours, bedtime, Standard account |
| 🚫 Websites | Always-blocked groups, extra sites, blocked search words |
| ⏰ Schedules | Timed blocks (new) |
| 🛡️ Safe browsing & DNS | SafeSearch, YouTube Restricted, InPrivate/Guest, history, DNS filter |
| 🧪 Test my blocks | Checks that the blocks actually work (new) |
| 📱 iPad / iPhone | Screen Time steps |

**Apply Family Plan** works as before and covers the Kids, Websites and Safe browsing tabs.

## Timed blocks

Example: **No social media, school nights (Sun-Thu), 21:00 to 07:00.**

- Each timed block has:
  - a name
  - days: school nights, weekdays, weekends or every day
  - a start and end time
  - any of the website groups (Social media, Games, Video, Chat, AI chatbots and others)
- An end time earlier than the start time runs past midnight. The day rule applies to the
  evening the block starts, so "school nights 21:00-07:00" blocks Sunday night until Monday
  07:00 but leaves Friday night alone.
- **Save timed blocks** goes through Verified Run. It writes a small runner to
  `C:\ProgramData\PC Security Toolkit\Family Schedule.ps1` and registers the task
  `\PC Security Toolkit\Family Schedule` (runs as SYSTEM).
- **When the task runs:** at each start and end time, at start-up and at sign-in. Nothing runs
  in between. Because it also runs at start-up and sign-in, the state is right even if the PC
  was off or asleep at the switch time.
- **What the task does:** works out which blocks apply right now and rewrites only its own
  marked hosts section (`# >>> PC Security Toolkit Family Schedule >>>`). It writes nothing
  when the result hasn't changed.
- **Locked folder:** the runner holds its own copy of the schedule logic and the settings.
  Setup locks its folder to Administrators and SYSTEM, because SYSTEM runs that file.
  It never reads anything a child's account could edit.
- Timed blocks use the hosts file, so they apply to everyone on the PC, like the always-blocked
  list. Browsers can keep a site open for a minute or two after a block starts. Closing and
  reopening the browser makes it immediate.
- **Removal:** delete every timed block and save, or click **Turn Family Plan off**. Recovery
  Mode's "remove Family Plan" deletes the task first, then the hosts section and the runner.

## Test my blocks

**Run the test** checks up to 8 sites from each group:
- the always-blocked groups and extra sites
- each timed block

For each site it asks this PC's own resolver (the same path a browser takes, hosts file first)
what the name points to:

| Result | Meaning |
|---|---|
| ✅ Blocked on this PC | The name points to `0.0.0.0`: the block works. |
| ❌ Reachable (address) | The name still points to a real server. Apply hasn't run, or failed. |
| ✅ No answer | The site can't load either way (offline, or the family DNS filter refused it). |

A timed block outside its hours is expected to be **reachable**. If it shows as blocked, the
switch didn't happen and the test fails.

The test also lists the browser block-list counts, whether SafeSearch is forced, and which
family DNS filter is on. It changes nothing.

## Files

| File | Purpose |
|---|---|
| `Engine/Family Schedule.ps1` | Pure logic: time windows, day rules, validation, hosts section, block-test verdicts, runner and install script text. |
| `Tests/Family Schedule Tests.ps1` | Fake-clock tests, including running the generated runner on a temporary fake hosts file. In CI. |
