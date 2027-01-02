# Security and privacy audit

Done for issue #64 by reading the code and by running tests against the real servers with stand-ins for dangerous steps. This is not an outside penetration test. This repository is public, so weaknesses are described in general words.

| Area | Result | Evidence |
|---|---|---|
| Owner and Guest isolation | Holds | `test_windows_mode_isolation.py`, `test_guest_boundary.py`, `test_owner_mode.py`, Guest monkey runs |
| Only this computer can connect | Holds on all three systems | Token, Host and Origin tests; launcher check on macOS and Linux |
| Requests that change something | Fixed: they now need POST and the page's token | `test_state_changing_routes_need_post` |
| Administrator approval | Holds: nothing runs until RUN is typed, and a changed file is refused | `test_setup_and_run_safety.py` |
| Verified Run shows what will run | Fixed: text the window cannot show truthfully is refused | Same file |
| Protected network services | Holds in Verified Run. Fixed in Recovery | `Network Rescue Tests.ps1`, `Recovery Tests.ps1` |
| Scripts that run as SYSTEM | Fixed: one shared lock, applied before the script is written, for all features that use the folder. Links are refused | `System Folder Tests.ps1`, with real permissions on disposable Windows |
| Snapshot before a change | Fixed: no snapshot, no change | `test_owner_server_safety.py`, `Recovery Tests.ps1` |
| Restore from a snapshot | Fixed: only settings and services the toolkit tracks; giving administrator rights back is asked first | `Recovery Tests.ps1` |
| Config files | Fixed: a damaged Family file stays locked, and a failed save keeps the old file | `test_owner_server_safety.py` |
| Cloud AI | Fixed: key and consent belong to one address; Wi-Fi names are removed. Sending needs consent | Same file, with a stand-in provider |
| Local AI | Fixed: models that run in the cloud are refused | Same file |
| Other communication | No telemetry found. Fixed: the iPhone backup check went online without asking (D43). Every other connection starts with a button that says so: update check, tool and voice downloads, chosen AI provider, blocked-site test, Network Rescue checks. Listing devices at home also asks the local DNS server for their names | Reading every network call in `Engine`; recorded calls in the mocked server |
| Downloads | Files are checked for the expected publisher and are not started or kept when that fails | `test_unsigned_download_is_never_started_or_kept`; real files checked on disposable Windows |
| Update button | Fixed: it no longer writes program files | `test_update_never_downloads_or_overwrites_program_files` |
| One-file installer | Open: no pinned version and no signature (O01) | See [Install and update validation](Install%20and%20Update%20Validation.md) |
| Rights after installation with the wizard | Hold: normal accounts cannot change the program folder, `Engine`, `Installer` or `Tools`; they can write to the data folders | `Installer Smoke Test.ps1` on hosted Windows |
| Family PIN | Design limit (O05) | |

## Not checked

- Network traffic was not captured, so "no telemetry" rests on the code and on recorded calls.
- No real AI provider received a request.
- The signing certificate. The wizard built by the workflow is unsigned.
- USB Peripheral Defense (issue #65).

## Before the next release

An independent person or AI should review D01 to D23 and D43 in the [Defect register](Defect%20Register.md), starting with D16 to D22. Those changes touch Recovery, Verified Run and folders used by the SYSTEM account.
