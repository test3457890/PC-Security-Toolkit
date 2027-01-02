# Defect register

Pre-release QA for issue #64, branch `build/qa-64-cross-platform`, started from main `4742407` on 2027-01-02.

Priority: P1 is a safety, privacy or data-loss problem, or a message that says something is safe or done when it is not. P2 is a feature that does not work. P3 is a smaller problem.

"Regression test" names the test that fails on the code before the fix. Where the last column says "by the monkey tester", that tester found it and repeats the check. This repository is public, so security fixes are described in general words only.

## Fixed on this branch

| ID | Priority | Platform | Problem | Regression test |
|---|---|---|---|---|
| D01 | P1 | Windows Owner | Changes to settings went ahead even when the safety snapshot could not be saved | `test_change_stops_when_the_snapshot_was_not_saved`, `test_startup_item_stays_when_the_snapshot_fails` |
| D02 | P1 | Windows Owner | A damaged Family Plan file was treated as "no PIN set" | `test_damaged_family_file_stays_locked` |
| D03 | P1 | Windows Owner | An empty save could erase the Family Plan | `test_saving_no_settings_does_not_erase_the_family_plan` |
| D04 | P1 | Windows Owner | Saves that failed were reported as done | `test_failed_saves_are_reported_and_leave_the_old_file` |
| D05 | P1 | Windows Owner | Local AI could pick an Ollama model that runs in the cloud | `test_local_ai_never_uses_an_ollama_cloud_model` |
| D06 | P1 | Windows Owner | The Wi-Fi name could stay in text meant to have private details removed | `test_wifi_name_is_removed_however_it_is_written`, `test_bug_report_hides_the_wifi_name_however_it_is_written` |
| D07 | P1 | Windows Owner | A saved AI key and the consent for it were not tied to the address they were given for | `test_saved_key_and_consent_belong_to_one_address` |
| D08 | P1 | Windows Owner | Some requests that only read data could also change state | `test_state_changing_routes_need_post` |
| D09 | P1 | Windows Owner | The update button could write over program files | `test_update_never_downloads_or_overwrites_program_files` |
| D10 | P1 | Windows Owner | The tool download did not reach its signature check, and failures looked like success | `test_download_tool_reaches_the_download_and_reports_failure`, `test_unsigned_download_is_never_started_or_kept` |
| D11 | P1 | Windows Owner | Firewall scripts hid errors, so a block that failed looked active | `test_firewall_scripts_do_not_hide_failures` |
| D12 | P1 | Windows Owner | Blocking an address accepted this PC, the router and invalid text | `test_block_address_refuses_what_cannot_or_must_not_be_blocked`, `test_block_address_refuses_the_router` |
| D13 | P1 | Windows Owner | Blocking a browser extension replaced the entries already in the list | `test_block_extension_keeps_other_entries_and_reports_failure` |
| D14 | P1 | Windows Owner | Startup names with special characters could match other startup items | `test_startup_names_are_taken_literally` |
| D15 | P1 | Windows Owner | Nearby devices were listed on networks that were not labelled Home | `test_other_devices_are_listed_only_on_a_network_labelled_home` |
| D16 | P1 | Windows | Recovery carried on after its own safety snapshot failed | `Recovery Tests.ps1` |
| D17 | P1 | Windows | Recovery trusted everything written in a snapshot file, and could turn off services the network needs | `Recovery Tests.ps1` |
| D18 | P1 | Windows | Recovery said Safe Mode, adapter, hosts and account changes were done when Windows had refused them | `Recovery Tests.ps1` |
| D19 | P1 | Windows | An update that failed halfway left no working toolkit | `test_update_that_fails_halfway_puts_the_old_version_back` |
| D20 | P1 | Windows | Verified Run could show text that differs from what runs | `test_text_that_the_window_cannot_show_truthfully_is_refused` |
| D21 | P1 | Windows | Two features kept scripts for the SYSTEM account in a folder that was not locked first | `System Folder Tests.ps1`, `test_family_script.py` |
| D22 | P1 | Windows | Rescue Link removed its undo record even when something was still open, so Undo could not run again | `System Folder Tests.ps1` |
| D23 | P1 | macOS, Linux | With no protection readable, the report still gave a score of 100 | `test_no_score_when_no_protection_could_be_read` |
| D43 | P1 | Windows Owner | The iPhone backup check downloaded a version list from the internet without asking, while the page and the report said "offline". It is now a box you tick, off by default | `test_the_version_list_is_downloaded_only_when_asked_for`, `test_the_page_must_ask_for_it` |
| D24 | P2 | Windows Owner | The Family tab failed on a PC with a network adapter that has no IPv4 DNS server | `test_family_status_works_when_an_adapter_has_no_dns_server` |
| D25 | P2 | Windows Owner | Odd values in Family settings, and a very large number of days in the hack check, caused server errors | `test_odd_values_from_the_page_are_refused_not_crashed_on` |
| D26 | P2 | Windows Owner | "Install offline voice" said a window had opened when it had not, and wrote its script where an installed copy cannot use it | `test_voice_install_reports_a_window_that_did_not_open` |
| D27 | P2 | Windows Owner | Open buttons and the restore preview reported success after a failure | `test_open_reports_a_failed_launch`, `test_restore_preview_reports_failure` |
| D28 | P2 | Windows Owner | Two reports saved in the same minute overwrote each other | `test_two_reports_in_one_minute_are_both_kept` |
| D29 | P2 | Windows Owner | HEAD requests hung the server, which handles one request at a time | `test_head_is_refused_quickly_instead_of_hanging` |
| D30 | P2 | Windows Owner | Buttons did nothing and said nothing when the server was not running | by the monkey tester (`monkey_ui.py`) |
| D31 | P2 | Windows Owner | Repeated clicks started the same slow check several times | by the monkey tester (`monkey_ui.py`) |
| D32 | P2 | Windows Owner | Clean Safe Caches did not report files it had to leave behind | `test_clean_caches_says_what_it_had_to_leave` |
| D33 | P2 | Windows Owner | Honeypot setup could replace a PuTTY session key that was already there | `Honeypot Policy Tests.ps1` |
| D34 | P2 | macOS, Linux | Stop did not end the program while a browser kept a connection open | `test_stop_ends_the_program_while_a_browser_connection_is_open` |
| D35 | P2 | macOS, Linux | One browser connection that never finished blocked everyone else | `test_a_browser_that_never_returns_does_not_block_the_server` |
| D36 | P2 | macOS, Linux | A folder that may not be read, or a download that disappears, stopped the whole scan | `test_a_folder_that_may_not_be_read_does_not_stop_the_scan`, `test_a_download_that_disappears_is_skipped` |
| D37 | P2 | macOS, Linux | Ports only this computer can reach were listed as reachable | `test_ports_only_this_computer_can_reach_are_left_out`, `test_loopback_addresses` |
| D38 | P2 | macOS | The stealth mode wording of newer macOS versions was not understood | `test_stealth_mode_wording_of_old_and_new_macos` |
| D39 | P2 | Windows Owner | Text was unreadable in six themes; the device buttons in the Aero theme were white on white | by the monkey tester (contrast check) |
| D40 | P3 | Windows Owner | Some controls had no name for screen readers | by the monkey tester |
| D41 | P3 | Windows Owner | The page scrolled sideways in narrow windows | by the monkey tester |
| D42 | P3 | Windows Owner | Every repeat scan took as long as the first | measured, see [Test results](Test%20Results.md) |

## Open

None of these is fixed here. Each needs an owner decision, belongs to another pull request, or cannot be tested safely without a disposable PC.

| ID | Priority | Problem | Why it is open |
|---|---|---|---|
| O01 | P1 | The one-file installer fetches the newest `main` branch with no pinned version or signature | It conflicts with the portfolio updater rules. The answer depends on the signing and release decisions |
| O02 | P2 | The Update Check message when offline can be misread | PR #62 already changes it |
| O03 | P2 | The uninstaller always reports success, also when a file could not be moved. The data stays where it was | Found by reading the code. Normal removal passes on hosted Windows; removal with a file that cannot be moved still needs a test there |
| O04 | P2 | A setup step that fails is not shown by the setup wizard | Found by reading the code; a failing step was not tried with the real wizard. PR #62 changes the installer build |
| O05 | P2 | The Family PIN is a screen lock, not a strong barrier: its wait time resets with the server, and an administrator can remove the settings file | Design limit. A child should use a standard account |
| O06 | P3 | The Owner server handles one request at a time, so a slow check delays the next click | A redesign, outside a QA branch |
| O07 | P3 | The Rescue Link helper side does not check that its own closing steps worked | Needs two PCs and a cable |
| O08 | P3 | Watch Mode remembers programs and addresses it has seen for as long as it runs | Small; no leak found, but a full day was not measured. See [Test results](Test%20Results.md) |
| O09 | P3 | `test_replaced_folder_is_refused_before_the_next_write` failed once in the first full run and passed every time after that | It was there before this branch. Cause not found |
