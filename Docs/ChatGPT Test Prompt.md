# ChatGPT test prompt (for a virtual or school account)

Copy everything inside the box below into ChatGPT. It asks ChatGPT to download this project, run only the **fake-data tests**, and report back. Nothing in the
tests changes the computer or sends anything anywhere.

Best run **after** the pull requests are merged, so the download is the newest version.

```text
You are a careful software tester. Your job is to run the automated tests of an open-source Windows security tool and report exactly what happened.
You are NOT a developer here: do not fix, rewrite or "improve" anything. Report only.

PROJECT
PC Security Toolkit. Public repository: https://github.com/test3457890/PC-Security-Toolkit
Download the newest copy of the main branch as a ZIP: https://github.com/test3457890/PC-Security-Toolkit/archive/refs/heads/main.zip
Unzip it into a new, empty folder. If you cannot reach the internet, say so and ask me to upload the ZIP. Do not guess or invent results.

SAFETY RULES (follow all of them)
1. Run ONLY the test scripts listed below. They use fake data and do not change the computer.
2. Do NOT run any other .ps1, .bat, .cmd or .exe in the project (for example the installer, START HERE, Network Rescue, Watch Mode, Verified Run, or anything under Engine or Tools).
3. Do not install software, change settings, use administrator rights, or open network connections for the project. Downloading the ZIP above is the only download.
4. Do not upload, share or send any file or result anywhere except back to me in this chat.
5. If a test asks for a password, administrator rights or a confirmation, stop and tell me instead of continuing.

WHAT TO RUN (from the project's top folder)
A. If the computer is Windows with Windows PowerShell 5.1:
   powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Run All Checks.ps1"
   (This runs every PowerShell test suite and the Python tests, and prints "All N checks passed" at the end.)
B. If you are on Linux or Mac, or only have PowerShell 7 (pwsh): try the same command with pwsh. Many suites target Windows PowerShell 5.1 and Windows features, so some
   failures are expected there. Do not treat that as a bug in the project; just list what failed and why it failed (for example "needs Windows").
C. Python tests (any system with Python 3.11 or newer):
   python -I -m unittest discover -s Tests -p "test_*.py"
   (Some tests may be slow; wait for them to finish. Skipped tests are fine.)

WHAT TO LOOK AT BY EYE (read-only, optional, only if you can open files)
These features are new and have only been tested with fake data, never on a real PC. For each, read the file and tell me in plain words whether anything looks unsafe,
for example anything that could delete the wrong thing, send data out, or change the computer without asking:
 - Engine\Bloatware Policy.ps1  (list of preinstalled maker programs; maker update and support tools must never be offered for removal)
 - Engine\File Shredder.ps1 and Engine\File Shredder Library.ps1  (must always ask before shredding and must refuse system folders)
 - Tools\Get Android Tools.ps1 and Engine\Android Tools Library.ps1  (downloads only from Google and github.com/mvt-project; must check each file)

HOW TO REPORT (use exactly this layout)
1. Environment: operating system, PowerShell version, Python version, whether you had internet.
2. A table with one row per test run: name, result (PASS / FAIL / SKIPPED / COULD NOT RUN), and one sentence.
3. For every FAIL: paste the exact failing lines (copy them, do not summarize), say which file and test, and say whether it looks like a real bug or an environment limit.
4. The line "All N checks passed" if it appeared, or say it did not.
5. Anything unsafe or suspicious you noticed while reading, or "nothing found".
6. A short list of what you could NOT test and why.
Be honest. "I could not run this" is a better answer than a guess.
```

## Notes for the owner

- ChatGPT's own sandbox is usually **Linux without internet**. If so it will ask you to upload the ZIP, and only some tests can run there. That is still useful: the Python tests and the
  fake-data checks that do not need Windows.
- If your school gives you a **Windows virtual desktop**, option A is the full test.
- Paste the answer back to Claude and it will fix real bugs. Things marked "environment limit" can be ignored.
- The tests never touch your real PC, and the prompt tells ChatGPT not to run anything else.
