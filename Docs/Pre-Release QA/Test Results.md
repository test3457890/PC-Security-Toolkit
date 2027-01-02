# Test results

Branch `build/qa-64-cross-platform`, 2027-01-02. "Before" is main `4742407`. Local runs used Windows 11 Home build 26300 without administrator rights.

## Before and after

| Check | Before | After |
|---|---|---|
| Existing suites on main | All pass, apart from one test that failed once (O09) | All pass |
| PowerShell suites | 22 | 25, each on PowerShell 5.1 and 7 |
| Python tests, full local run | 217 tests, 32 skipped, 1 error (O09) | 268 tests, 33 skipped, all pass |
| New tests run against the old code | They fail; that is how each defect was confirmed | They pass |
| API monkey, Owner | Server errors, false success messages | Seeds 1 to 7, 64 and 65 pass |
| API monkey, Guest | No defect found | Seeds 1, 2, 3, 8 and 64 pass |
| API monkey, macOS and Linux server | Not run | Seeds 1, 2, 64, 65 and 66 pass |
| Browser monkey, Owner | Silent buttons, unnamed controls, unreadable text, sideways scrolling | Seeds 4, 5, 6, 64, 65 and 66 pass |
| Browser monkey, Guest | No defect found | Seeds 64 and 65 pass |
| Browser monkey, macOS and Linux | Not run | Seed 64 passes |

Skipped tests need a disposable PC, another system or Firefox. The disposable ones run on hosted Windows.

Old suites passing while these defects existed is the main lesson: they tested rules and text, and rarely the running server.

## Hosted runs

- QA cross-platform campaign, run 53335597935, commit `3d125b0`: all 16 jobs pass (6 Windows, 5 macOS and Ubuntu, 5 Linux containers).
- Guest safety checks, run 53335597936, same commit: all jobs pass.
- The first hosted run (53334486586) failed on all Windows Server jobs. The cause was a real defect, D24, that this PC could not show.

- Commit `2fdd84e`, runs 53338329316, 53338329447, 53338353891 and 53338353988: all 33 jobs pass, including Build installer, which installs and removes the setup wizard. CodeQL reported one alert on a line in a test, a false alarm. The line was changed and the alert is gone.
- Commit `0d7cb95`: the browser monkey failed once on the Intel Mac. The tester itself had ended the session: Tab and Enter landed on the End session button. The toolkit did what it should. The tester now skips that button for keys too, as it already did for clicks.

Results for the last commit are on the pull request.

## The monkey testers

Both use a temporary copy of the toolkit. On Windows, commands that would change the PC are recorded instead of run.

```
python Tests/monkey_api.py --target owner --seed 64 --steps 300
python Tests/monkey_ui.py --target owner --seed 64 --seconds 60
```

- Targets: `owner` and `guest` on Windows, `unix` on macOS and Linux.
- The same seed repeats the same actions. A failure prints its seed and step, and saves the actions and the server log in `PCST monkey results` in the temporary folder. `--out` picks another folder.
- `monkey_api.py` sends valid, malformed, oversized and simultaneous requests, breaks connections halfway, damages settings files, makes commands fail, and stops, kills and restarts the server. Folders that may not be read or written, failed downloads and a missing network are covered by the regression tests instead.
- `monkey_ui.py` needs Node 22 and Chrome, Edge or Chromium. It opens every page at several window sizes, then clicks, types, presses keys, goes back, reloads and loses the server at random. It also checks text contrast in every theme, names of controls and sideways scrolling. Exit code 3 means no browser was found, so nothing was tested.
- Some answers with status 500 are expected: the tester made that command fail, and the server reported it.

## Performance

| Measurement | Before | After |
|---|---|---|
| Owner scan, PowerShell 5.1, first | 14.4 to 19.1 s | 15.2 s |
| Owner scan, PowerShell 5.1, repeated | as the first | 5.7 s |
| Dashboard load | not measured | 0.1 to 0.3 s |
| Dashboard memory during a monkey run | not measured | 1.1 to 1.4 MB, no growth pattern |
| Programs left after the full test run | not measured | none |

Watch Mode used 46 seconds of processor time in eight minutes, including startup, and left no other program running. Its memory use moved between 190 and 256 MB. To look for a leak, each of its six watchers then ran alone without pauses for 75 to 95 seconds. After clearing unused memory, each stayed at 78 to 80 MB. A full day was not measured.

## Accessibility

Checked by the browser monkey: every control has a name, text has enough contrast in all themes, pages fit a narrow window, and random key presses cause no errors. Checked by reading the page: everything that can be clicked can also be reached with the Tab key, and Escape closes dialogs. Not checked: a real screen reader, high zoom in Windows settings, and touch.
