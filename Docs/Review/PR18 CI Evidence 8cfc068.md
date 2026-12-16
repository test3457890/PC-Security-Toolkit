# CI evidence for PR #18 at commit 8cfc068

These lines were extracted unedited from the GitHub Actions job logs of run 49851838762 (push, 8cfc068). Only test-result and evidence lines are kept. Full logs: https://github.com/test3457890/PC-Security-Toolkit/actions/runs/49851838762 (the pull_request run 49851858139 also passed).

Tests marked "skipped" in the guest-http jobs are Windows-only or browser tests. Those run in the dedicated windows-integration, firefox-extension and branded-chromium jobs further down.

```text
===== job: branded-chromium =====
9Z Current runner version: '2.338.2'
Version: 20261111.635
Version: 20261129.15.1
[command]/usr/bin/git version
git version 2.56.1
[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
  node-version: 22
[36;1m  if [ -z "$exe" ]; then echo "| $name | NOT TESTED (not installed) |" >> "$GITHUB_STEP_SUMMARY"; continue; fi[0m
[36;1m    0) echo "| $name | PASS |" >> "$GITHUB_STEP_SUMMARY" ;;[0m
[36;1m    3) echo "| $name | NOT TESTED (unpacked extension refused) |" >> "$GITHUB_STEP_SUMMARY" ;;[0m
PASS: Google Chrome 158.0.8127.88 (extension loaded by DevTools Extensions.loadUnpacked): isolated cookie review, Strict/auth protection, site validation, selected removal, allowlist, alarms.
PASS: Microsoft Edge 158.0.4370.45 (extension loaded by --load-extension): isolated cookie review, Strict/auth protection, site validation, selected removal, allowlist, alarms.
PASS: Brave 159.0.8154.59 (extension loaded by --load-extension): isolated cookie review, Strict/auth protection, site validation, selected removal, allowlist, alarms.
[command]/usr/bin/git version
git version 2.56.1
===== job: chromium-extension =====
6Z Current runner version: '2.338.2'
Version: 20261111.635
Version: 20261129.15.1
[command]/usr/bin/git version
git version 2.56.1
[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
  node-version: 22
libatk-bridge2.0-0t64 is already the newest version (2.60.4-0ubuntu0.1).
libatk1.0-0t64 is already the newest version (2.60.4-0ubuntu0.1).
libatspi2.0-0t64 is already the newest version (2.60.4-0ubuntu0.1).
libcairo2 is already the newest version (1.18.4-3).
libglib2.0-0t64 is already the newest version (2.88.0-1ubuntu0.1).
libnspr4 is already the newest version (2:4.38.2-1ubuntu1).
libnss3 is already the newest version (2:3.120-1ubuntu2.2).
libx11-6 is already the newest version (2:1.8.13-1ubuntu0.1).
libxcb1 is already the newest version (1.17.0-2ubuntu1).
libxcomposite1 is already the newest version (1:0.4.6-1build1).
libxdamage1 is already the newest version (1:1.1.7-1).
libxext6 is already the newest version (2:1.3.4-1build3).
libxfixes3 is already the newest version (1:6.0.0-2build2).
libxkbcommon0 is already the newest version (1.13.1-1).
libxrandr2 is already the newest version (2:1.5.4-1build1).
xvfb is already the newest version (2:21.1.22-1ubuntu1.3).
fonts-noto-color-emoji is already the newest version (2.051-1build1).
libfontconfig1 is already the newest version (2.17.1-3ubuntu1).
libfreetype6 is already the newest version (2.14.2+dfsg-1ubuntu0.2).
fonts-liberation is already the newest version (1:2.1.5-3build1).
PASS: real Chromium isolated cookie review, selected removal, allowlist, alarms and metadata-only storage; Guest dashboard desktop/mobile smoke test.
[command]/usr/bin/git version
git version 2.56.1
===== job: firefox-extension =====
6Z Current runner version: '2.338.2'
Version: 20261111.635
Version: 20261129.15.1
[command]/usr/bin/git version
git version 2.56.1
[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
[36;1mfirefox --version; geckodriver --version | head -1[0m
test_first_party_isolated_review (Tests.test_browser_privacy_firefox.FirefoxFirstPartyIsolationTests.test_first_party_isolated_review) ... ok
Ran 2 tests in 38.878s
OK
[command]/usr/bin/git version
git version 2.56.1
===== job: guest-http__macos-latest_ =====
0Z Current runner version: '2.338.2'
Version: 20261111.635
Version: 20261207.0551.1
[command]/opt/homebrew/bin/git version
git version 2.56.1
[command]/opt/homebrew/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
test_empty_sandbox_profile (test_browser_privacy.BrowserPrivacyTests.test_empty_sandbox_profile) ... ok
test_guest_does_not_allow_privacy_route (test_browser_privacy.BrowserPrivacyTests.test_guest_does_not_allow_privacy_route) ... ok
test_minimal_permissions (test_browser_privacy.BrowserPrivacyTests.test_minimal_permissions) ... ok
Browser privacy fixture checks passed
test_rules_and_syntax (test_browser_privacy.BrowserPrivacyTests.test_rules_and_syntax) ... ok
Browser privacy UI and scheduled review fixtures passed
test_ui_workflow (test_browser_privacy.BrowserPrivacyTests.test_ui_workflow) ... ok
test_first_party_isolated_review (test_browser_privacy_firefox.FirefoxFirstPartyIsolationTests.test_first_party_isolated_review) ... skipped 'Selenium, Firefox and geckodriver are required'
test_no_access_until_user_answers_native_prompt (test_browser_privacy_firefox.FirefoxNativePermissionPromptTests.test_no_access_until_user_answers_native_prompt) ... skipped 'Selenium, Firefox and geckodriver are required'
test_all_existing_mutation_routes_denied (test_guest_boundary.GuestHTTPTests.test_all_existing_mutation_routes_denied) ... ok
test_bounded_json (test_guest_boundary.GuestHTTPTests.test_bounded_json) ... ok
test_consent_before_scan (test_guest_boundary.GuestHTTPTests.test_consent_before_scan) ... ok
test_dashboard_declares_guest_mode (test_guest_boundary.GuestHTTPTests.test_dashboard_declares_guest_mode) ... ok
test_localhost_origin_matches_requested_host (test_guest_boundary.GuestHTTPTests.test_localhost_origin_matches_requested_host) ... ok
test_new_dashboard_has_no_automatic_scan_or_storage (test_guest_boundary.GuestHTTPTests.test_new_dashboard_has_no_automatic_scan_or_storage) ... ok
test_no_automatic_persistence_and_no_pruning (test_guest_boundary.GuestHTTPTests.test_no_automatic_persistence_and_no_pruning) ... ok
test_scan_failure_is_an_error_without_private_exception_text (test_guest_boundary.GuestHTTPTests.test_scan_failure_is_an_error_without_private_exception_text) ... ok
test_shutdown (test_guest_boundary.GuestHTTPTests.test_shutdown) ... ok
test_token_host_origin_and_methods (test_guest_boundary.GuestHTTPTests.test_token_host_origin_and_methods) ... ok
test_python_and_javascript_syntax (test_guest_boundary.SyntaxTests.test_python_and_javascript_syntax) ... ok
test_restricted_export_and_consent_ui (test_guest_boundary.SyntaxTests.test_restricted_export_and_consent_ui) ... ok
test_absent_not_claimed_clean (test_guest_browser_inventory.GuestBrowserInventoryTests.test_absent_not_claimed_clean) ... ok
test_mac_cache_separate_from_profile (test_guest_browser_inventory.GuestBrowserInventoryTests.test_mac_cache_separate_from_profile) ... ok
test_metadata_only_and_symlink_refusal (test_guest_browser_inventory.GuestBrowserInventoryTests.test_metadata_only_and_symlink_refusal) ... ok
test_guest_is_still_the_default_even_with_the_full_toolkit_present (test_owner_mode.OwnerModeTests.test_guest_is_still_the_default_even_with_the_full_toolkit_present) ... skipped 'Owner Mode uses the Windows PowerShell server'
test_owner_mode_needs_the_full_dashboard (test_owner_mode.OwnerModeTests.test_owner_mode_needs_the_full_dashboard) ... skipped 'Owner Mode uses the Windows PowerShell server'
test_owner_mode_serves_full_toolkit_with_same_request_checks (test_owner_mode.OwnerModeTests.test_owner_mode_serves_full_toolkit_with_same_request_checks) ... skipped 'Owner Mode uses the Windows PowerShell server'
test_declined_owner_consent_does_not_create_report (test_owner_review_runtime.OwnerReviewRuntimeTests.test_declined_owner_consent_does_not_create_report) ... skipped 'Owner Security Review is Windows PowerShell'
test_disposal_preflight_never_erases_fixture (test_owner_review_runtime.OwnerReviewRuntimeTests.test_disposal_preflight_never_erases_fixture) ... skipped 'Owner Security Review is Windows PowerShell'
test_menu_exits_on_end_of_input (test_owner_review_runtime.OwnerReviewRuntimeTests.test_menu_exits_on_end_of_input) ... skipped 'Owner Security Review is Windows PowerShell'
test_persistent_hash_only_case (test_owner_review_runtime.OwnerReviewRuntimeTests.test_persistent_hash_only_case) ... skipped 'Owner Security Review is Windows PowerShell'
test_vm_plan_is_printed_not_run (test_owner_review_runtime.OwnerReviewRuntimeTests.test_vm_plan_is_printed_not_run) ... skipped 'Owner Security Review is Windows PowerShell'
test_extracted_real_server_consent_denials_and_clean_shutdown (test_package_integration.ExtractedStartupTests.test_extracted_real_server_consent_denials_and_clean_shutdown) ... ok
test_missing_dashboard_stops_before_listener (test_package_integration.ExtractedStartupTests.test_missing_dashboard_stops_before_listener) ... ok
test_complete_reproducible_package_and_no_overwrite (test_package_integration.PackageTests.test_complete_reproducible_package_and_no_overwrite) ... ok
test_missing_input_fails_before_output (test_package_integration.PackageTests.test_missing_input_fails_before_output) ... ok
test_failed_unrecognized_and_timed_out_queries_are_unknown (test_scan_observations.ObservationTests.test_failed_unrecognized_and_timed_out_queries_are_unknown) ... ok
test_linux_missing_checks_do_not_claim_unencrypted_or_disabled (test_scan_observations.ObservationTests.test_linux_missing_checks_do_not_claim_unencrypted_or_disabled) ... ok
test_mac_missing_checks_never_become_disabled_findings (test_scan_observations.ObservationTests.test_mac_missing_checks_never_become_disabled_findings) ... ok
test_recognized_states (test_scan_observations.ObservationTests.test_recognized_states) ... ok
test_broadly_writable_install_folder_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_broadly_writable_install_folder_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_defender_cache_scan_eicar_test_file (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_defender_cache_scan_eicar_test_file) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_defender_cache_scan_harmless_file (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_defender_cache_scan_harmless_file) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_extra_action_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_extra_action_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_foreign_task_with_same_name_is_never_overwritten (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_foreign_task_with_same_name_is_never_overwritten) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_integrity_files_are_locked_while_they_load (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_integrity_files_are_locked_while_they_load) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_permissions_widened_after_registration_are_refused_at_run_time (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_permissions_widened_after_registration_are_refused_at_run_time) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
Download the official HitmanPro and Malwarebytes binaries and verify their ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_schedule_register_inspect_run_and_remove (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_schedule_register_inspect_run_and_remove) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_scheduled_defender_quickscan_runs_through_task_scheduler (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_scheduled_defender_quickscan_runs_through_task_scheduler) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_scheduled_mode_without_task_refuses (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_scheduled_mode_without_task_refuses) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_specific_other_account_with_write_access_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_specific_other_account_with_write_access_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_tampered_module_code_never_runs_before_the_integrity_check (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_tampered_module_code_never_runs_before_the_integrity_check) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_tampered_run_level_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_tampered_run_level_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_toolkit_file_changed_after_registration_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_toolkit_file_changed_after_registration_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_verified_vendor_handle_blocks_replacement (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_verified_vendor_handle_blocks_replacement) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_wrong_vendor_tampered_and_unsigned_files_are_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_wrong_vendor_tampered_and_unsigned_files_are_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_every_loaded_module_is_covered_by_the_integrity_hash (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_every_loaded_module_is_covered_by_the_integrity_hash) ... ok
test_modules_load_only_after_the_task_hash_comparison (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_modules_load_only_after_the_task_hash_comparison) ... ok
test_scheduled_run_rechecks_permissions (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_scheduled_run_rechecks_permissions) ... ok
test_file_identity_is_bound_to_the_fixture_the_lab_created (test_windows_disposal_lab.DisposalLabTests.test_file_identity_is_bound_to_the_fixture_the_lab_created) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_gates_refuse_without_disposable_flag_or_acknowledgement (test_windows_disposal_lab.DisposalLabTests.test_gates_refuse_without_disposable_flag_or_acknowledgement) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_identity_record_cannot_be_reused_after_an_overwrite (test_windows_disposal_lab.DisposalLabTests.test_identity_record_cannot_be_reused_after_an_overwrite) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_refuses_anything_that_is_not_a_marked_synthetic_fixture (test_windows_disposal_lab.DisposalLabTests.test_refuses_anything_that_is_not_a_marked_synthetic_fixture) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain (test_windows_disposal_lab.DisposalLabTests.test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_lab_checks_identity_through_the_handle_that_writes (test_windows_disposal_lab.DisposalLabUnreachableTests.test_lab_checks_identity_through_the_handle_that_writes) ... ok
test_lab_is_not_loaded_by_any_toolkit_entry_point (test_windows_disposal_lab.DisposalLabUnreachableTests.test_lab_is_not_loaded_by_any_toolkit_entry_point) ... ok
test_preflight_keeps_erase_disabled (test_windows_disposal_lab.DisposalLabUnreachableTests.test_preflight_keeps_erase_disabled) ... ok
test_alternate_stream_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_alternate_stream_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_cancel_and_missing_file (test_windows_disposal_preflight.DisposalPreflightTests.test_cancel_and_missing_file) ... skipped 'Disposal preflight is Windows PowerShell'
test_custom_cloud_sync_folders_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_custom_cloud_sync_folders_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_hard_link_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_hard_link_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_hidden_and_read_only_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_hidden_and_read_only_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_junction_in_path_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_junction_in_path_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_open_handle_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_open_handle_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_outside_personal_folders_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_outside_personal_folders_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_plain_file_reports_storage_and_stays_disabled (test_windows_disposal_preflight.DisposalPreflightTests.test_plain_file_reports_storage_and_stays_disabled) ... skipped 'Disposal preflight is Windows PowerShell'
test_protected_names_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_protected_names_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_short_8dot3_name_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_short_8dot3_name_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_subst_drive_alias_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_subst_drive_alias_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_trailing_dot_and_device_prefix_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_trailing_dot_and_device_prefix_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_guest_never_reopens_owner_and_both_run_side_by_side (test_windows_mode_isolation.ModeIsolationTests.test_guest_never_reopens_owner_and_both_run_side_by_side) ... skipped 'Uses the Windows PowerShell server'
test_owner_never_reopens_guest (test_windows_mode_isolation.ModeIsolationTests.test_owner_never_reopens_guest) ... skipped 'Uses the Windows PowerShell server'
test_same_mode_is_reopened_not_duplicated (test_windows_mode_isolation.ModeIsolationTests.test_same_mode_is_reopened_not_duplicated) ... skipped 'Uses the Windows PowerShell server'
test_unlabelled_server_on_port_is_not_reopened (test_windows_mode_isolation.ModeIsolationTests.test_unlabelled_server_on_port_is_not_reopened) ... skipped 'Uses the Windows PowerShell server'
test_privacy_and_security_shortcut_requests_are_accepted (test_windows_owner_integrations.OwnerSettingsShortcutTests.test_privacy_and_security_shortcut_requests_are_accepted) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_camera_and_microphone_in_use_are_reported_then_cleared (test_windows_owner_integrations.WatchModeCameraMicrophoneTests.test_camera_and_microphone_in_use_are_reported_then_cleared) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
Ran 85 tests in 7.790s
OK (skipped=51)
[command]/opt/homebrew/bin/git version
git version 2.56.1
===== job: guest-http__ubuntu-latest_ =====
6Z Current runner version: '2.338.2'
Version: 20261111.635
Version: 20261129.15.1
[command]/usr/bin/git version
git version 2.56.1
[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
test_empty_sandbox_profile (test_browser_privacy.BrowserPrivacyTests.test_empty_sandbox_profile) ... ok
test_guest_does_not_allow_privacy_route (test_browser_privacy.BrowserPrivacyTests.test_guest_does_not_allow_privacy_route) ... ok
test_minimal_permissions (test_browser_privacy.BrowserPrivacyTests.test_minimal_permissions) ... ok
Browser privacy fixture checks passed
test_rules_and_syntax (test_browser_privacy.BrowserPrivacyTests.test_rules_and_syntax) ... ok
Browser privacy UI and scheduled review fixtures passed
test_ui_workflow (test_browser_privacy.BrowserPrivacyTests.test_ui_workflow) ... ok
test_first_party_isolated_review (test_browser_privacy_firefox.FirefoxFirstPartyIsolationTests.test_first_party_isolated_review) ... skipped 'Selenium, Firefox and geckodriver are required'
test_no_access_until_user_answers_native_prompt (test_browser_privacy_firefox.FirefoxNativePermissionPromptTests.test_no_access_until_user_answers_native_prompt) ... skipped 'Selenium, Firefox and geckodriver are required'
test_all_existing_mutation_routes_denied (test_guest_boundary.GuestHTTPTests.test_all_existing_mutation_routes_denied) ... ok
test_bounded_json (test_guest_boundary.GuestHTTPTests.test_bounded_json) ... ok
test_consent_before_scan (test_guest_boundary.GuestHTTPTests.test_consent_before_scan) ... ok
test_dashboard_declares_guest_mode (test_guest_boundary.GuestHTTPTests.test_dashboard_declares_guest_mode) ... ok
test_localhost_origin_matches_requested_host (test_guest_boundary.GuestHTTPTests.test_localhost_origin_matches_requested_host) ... ok
test_new_dashboard_has_no_automatic_scan_or_storage (test_guest_boundary.GuestHTTPTests.test_new_dashboard_has_no_automatic_scan_or_storage) ... ok
test_no_automatic_persistence_and_no_pruning (test_guest_boundary.GuestHTTPTests.test_no_automatic_persistence_and_no_pruning) ... ok
test_scan_failure_is_an_error_without_private_exception_text (test_guest_boundary.GuestHTTPTests.test_scan_failure_is_an_error_without_private_exception_text) ... ok
test_shutdown (test_guest_boundary.GuestHTTPTests.test_shutdown) ... ok
test_token_host_origin_and_methods (test_guest_boundary.GuestHTTPTests.test_token_host_origin_and_methods) ... ok
test_python_and_javascript_syntax (test_guest_boundary.SyntaxTests.test_python_and_javascript_syntax) ... ok
test_restricted_export_and_consent_ui (test_guest_boundary.SyntaxTests.test_restricted_export_and_consent_ui) ... ok
test_absent_not_claimed_clean (test_guest_browser_inventory.GuestBrowserInventoryTests.test_absent_not_claimed_clean) ... ok
test_mac_cache_separate_from_profile (test_guest_browser_inventory.GuestBrowserInventoryTests.test_mac_cache_separate_from_profile) ... ok
test_metadata_only_and_symlink_refusal (test_guest_browser_inventory.GuestBrowserInventoryTests.test_metadata_only_and_symlink_refusal) ... ok
test_guest_is_still_the_default_even_with_the_full_toolkit_present (test_owner_mode.OwnerModeTests.test_guest_is_still_the_default_even_with_the_full_toolkit_present) ... skipped 'Owner Mode uses the Windows PowerShell server'
test_owner_mode_needs_the_full_dashboard (test_owner_mode.OwnerModeTests.test_owner_mode_needs_the_full_dashboard) ... skipped 'Owner Mode uses the Windows PowerShell server'
test_owner_mode_serves_full_toolkit_with_same_request_checks (test_owner_mode.OwnerModeTests.test_owner_mode_serves_full_toolkit_with_same_request_checks) ... skipped 'Owner Mode uses the Windows PowerShell server'
test_declined_owner_consent_does_not_create_report (test_owner_review_runtime.OwnerReviewRuntimeTests.test_declined_owner_consent_does_not_create_report) ... skipped 'Owner Security Review is Windows PowerShell'
test_disposal_preflight_never_erases_fixture (test_owner_review_runtime.OwnerReviewRuntimeTests.test_disposal_preflight_never_erases_fixture) ... skipped 'Owner Security Review is Windows PowerShell'
test_menu_exits_on_end_of_input (test_owner_review_runtime.OwnerReviewRuntimeTests.test_menu_exits_on_end_of_input) ... skipped 'Owner Security Review is Windows PowerShell'
test_persistent_hash_only_case (test_owner_review_runtime.OwnerReviewRuntimeTests.test_persistent_hash_only_case) ... skipped 'Owner Security Review is Windows PowerShell'
test_vm_plan_is_printed_not_run (test_owner_review_runtime.OwnerReviewRuntimeTests.test_vm_plan_is_printed_not_run) ... skipped 'Owner Security Review is Windows PowerShell'
test_extracted_real_server_consent_denials_and_clean_shutdown (test_package_integration.ExtractedStartupTests.test_extracted_real_server_consent_denials_and_clean_shutdown) ... ok
test_missing_dashboard_stops_before_listener (test_package_integration.ExtractedStartupTests.test_missing_dashboard_stops_before_listener) ... ok
test_complete_reproducible_package_and_no_overwrite (test_package_integration.PackageTests.test_complete_reproducible_package_and_no_overwrite) ... ok
test_missing_input_fails_before_output (test_package_integration.PackageTests.test_missing_input_fails_before_output) ... ok
test_failed_unrecognized_and_timed_out_queries_are_unknown (test_scan_observations.ObservationTests.test_failed_unrecognized_and_timed_out_queries_are_unknown) ... ok
test_linux_missing_checks_do_not_claim_unencrypted_or_disabled (test_scan_observations.ObservationTests.test_linux_missing_checks_do_not_claim_unencrypted_or_disabled) ... ok
test_mac_missing_checks_never_become_disabled_findings (test_scan_observations.ObservationTests.test_mac_missing_checks_never_become_disabled_findings) ... ok
test_recognized_states (test_scan_observations.ObservationTests.test_recognized_states) ... ok
test_broadly_writable_install_folder_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_broadly_writable_install_folder_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_defender_cache_scan_eicar_test_file (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_defender_cache_scan_eicar_test_file) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_defender_cache_scan_harmless_file (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_defender_cache_scan_harmless_file) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_extra_action_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_extra_action_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_foreign_task_with_same_name_is_never_overwritten (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_foreign_task_with_same_name_is_never_overwritten) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_integrity_files_are_locked_while_they_load (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_integrity_files_are_locked_while_they_load) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_permissions_widened_after_registration_are_refused_at_run_time (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_permissions_widened_after_registration_are_refused_at_run_time) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
Download the official HitmanPro and Malwarebytes binaries and verify their ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_schedule_register_inspect_run_and_remove (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_schedule_register_inspect_run_and_remove) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_scheduled_defender_quickscan_runs_through_task_scheduler (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_scheduled_defender_quickscan_runs_through_task_scheduler) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_scheduled_mode_without_task_refuses (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_scheduled_mode_without_task_refuses) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_specific_other_account_with_write_access_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_specific_other_account_with_write_access_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_tampered_module_code_never_runs_before_the_integrity_check (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_tampered_module_code_never_runs_before_the_integrity_check) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_tampered_run_level_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_tampered_run_level_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_toolkit_file_changed_after_registration_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_toolkit_file_changed_after_registration_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_verified_vendor_handle_blocks_replacement (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_verified_vendor_handle_blocks_replacement) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_wrong_vendor_tampered_and_unsigned_files_are_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_wrong_vendor_tampered_and_unsigned_files_are_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_every_loaded_module_is_covered_by_the_integrity_hash (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_every_loaded_module_is_covered_by_the_integrity_hash) ... ok
test_modules_load_only_after_the_task_hash_comparison (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_modules_load_only_after_the_task_hash_comparison) ... ok
test_scheduled_run_rechecks_permissions (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_scheduled_run_rechecks_permissions) ... ok
test_file_identity_is_bound_to_the_fixture_the_lab_created (test_windows_disposal_lab.DisposalLabTests.test_file_identity_is_bound_to_the_fixture_the_lab_created) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_gates_refuse_without_disposable_flag_or_acknowledgement (test_windows_disposal_lab.DisposalLabTests.test_gates_refuse_without_disposable_flag_or_acknowledgement) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_identity_record_cannot_be_reused_after_an_overwrite (test_windows_disposal_lab.DisposalLabTests.test_identity_record_cannot_be_reused_after_an_overwrite) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_refuses_anything_that_is_not_a_marked_synthetic_fixture (test_windows_disposal_lab.DisposalLabTests.test_refuses_anything_that_is_not_a_marked_synthetic_fixture) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain (test_windows_disposal_lab.DisposalLabTests.test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_lab_checks_identity_through_the_handle_that_writes (test_windows_disposal_lab.DisposalLabUnreachableTests.test_lab_checks_identity_through_the_handle_that_writes) ... ok
test_lab_is_not_loaded_by_any_toolkit_entry_point (test_windows_disposal_lab.DisposalLabUnreachableTests.test_lab_is_not_loaded_by_any_toolkit_entry_point) ... ok
test_preflight_keeps_erase_disabled (test_windows_disposal_lab.DisposalLabUnreachableTests.test_preflight_keeps_erase_disabled) ... ok
test_alternate_stream_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_alternate_stream_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_cancel_and_missing_file (test_windows_disposal_preflight.DisposalPreflightTests.test_cancel_and_missing_file) ... skipped 'Disposal preflight is Windows PowerShell'
test_custom_cloud_sync_folders_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_custom_cloud_sync_folders_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_hard_link_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_hard_link_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_hidden_and_read_only_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_hidden_and_read_only_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_junction_in_path_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_junction_in_path_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_open_handle_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_open_handle_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_outside_personal_folders_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_outside_personal_folders_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_plain_file_reports_storage_and_stays_disabled (test_windows_disposal_preflight.DisposalPreflightTests.test_plain_file_reports_storage_and_stays_disabled) ... skipped 'Disposal preflight is Windows PowerShell'
test_protected_names_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_protected_names_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_short_8dot3_name_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_short_8dot3_name_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_subst_drive_alias_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_subst_drive_alias_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_trailing_dot_and_device_prefix_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_trailing_dot_and_device_prefix_blocked) ... skipped 'Disposal preflight is Windows PowerShell'
test_guest_never_reopens_owner_and_both_run_side_by_side (test_windows_mode_isolation.ModeIsolationTests.test_guest_never_reopens_owner_and_both_run_side_by_side) ... skipped 'Uses the Windows PowerShell server'
test_owner_never_reopens_guest (test_windows_mode_isolation.ModeIsolationTests.test_owner_never_reopens_guest) ... skipped 'Uses the Windows PowerShell server'
test_same_mode_is_reopened_not_duplicated (test_windows_mode_isolation.ModeIsolationTests.test_same_mode_is_reopened_not_duplicated) ... skipped 'Uses the Windows PowerShell server'
test_unlabelled_server_on_port_is_not_reopened (test_windows_mode_isolation.ModeIsolationTests.test_unlabelled_server_on_port_is_not_reopened) ... skipped 'Uses the Windows PowerShell server'
test_privacy_and_security_shortcut_requests_are_accepted (test_windows_owner_integrations.OwnerSettingsShortcutTests.test_privacy_and_security_shortcut_requests_are_accepted) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_camera_and_microphone_in_use_are_reported_then_cleared (test_windows_owner_integrations.WatchModeCameraMicrophoneTests.test_camera_and_microphone_in_use_are_reported_then_cleared) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
Ran 85 tests in 6.208s
OK (skipped=51)
[command]/usr/bin/git version
git version 2.56.1
===== job: guest-http__windows-latest_ =====
1Z Current runner version: '2.338.2'
Version: 20261207.648
Version: 20261213.340.1
[command]"C:\Program Files\Git\bin\git.exe" version
git version 2.56.1.windows.2
[command]"C:\Program Files\Git\bin\git.exe" -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
test_empty_sandbox_profile (test_browser_privacy.BrowserPrivacyTests.test_empty_sandbox_profile) ... ok
test_guest_does_not_allow_privacy_route (test_browser_privacy.BrowserPrivacyTests.test_guest_does_not_allow_privacy_route) ... ok
test_minimal_permissions (test_browser_privacy.BrowserPrivacyTests.test_minimal_permissions) ... ok
Browser privacy fixture checks passed
test_rules_and_syntax (test_browser_privacy.BrowserPrivacyTests.test_rules_and_syntax) ... ok
Browser privacy UI and scheduled review fixtures passed
test_ui_workflow (test_browser_privacy.BrowserPrivacyTests.test_ui_workflow) ... ok
test_first_party_isolated_review (test_browser_privacy_firefox.FirefoxFirstPartyIsolationTests.test_first_party_isolated_review) ... skipped 'Selenium, Firefox and geckodriver are required'
test_no_access_until_user_answers_native_prompt (test_browser_privacy_firefox.FirefoxNativePermissionPromptTests.test_no_access_until_user_answers_native_prompt) ... skipped 'Selenium, Firefox and geckodriver are required'
test_all_existing_mutation_routes_denied (test_guest_boundary.GuestHTTPTests.test_all_existing_mutation_routes_denied) ... ok
test_bounded_json (test_guest_boundary.GuestHTTPTests.test_bounded_json) ... ok
test_consent_before_scan (test_guest_boundary.GuestHTTPTests.test_consent_before_scan) ... ok
test_dashboard_declares_guest_mode (test_guest_boundary.GuestHTTPTests.test_dashboard_declares_guest_mode) ... ok
test_localhost_origin_matches_requested_host (test_guest_boundary.GuestHTTPTests.test_localhost_origin_matches_requested_host) ... ok
test_new_dashboard_has_no_automatic_scan_or_storage (test_guest_boundary.GuestHTTPTests.test_new_dashboard_has_no_automatic_scan_or_storage) ... ok
test_no_automatic_persistence_and_no_pruning (test_guest_boundary.GuestHTTPTests.test_no_automatic_persistence_and_no_pruning) ... ok
test_scan_failure_is_an_error_without_private_exception_text (test_guest_boundary.GuestHTTPTests.test_scan_failure_is_an_error_without_private_exception_text) ... ok
test_shutdown (test_guest_boundary.GuestHTTPTests.test_shutdown) ... ok
test_token_host_origin_and_methods (test_guest_boundary.GuestHTTPTests.test_token_host_origin_and_methods) ... ok
test_python_and_javascript_syntax (test_guest_boundary.SyntaxTests.test_python_and_javascript_syntax) ... ok
test_restricted_export_and_consent_ui (test_guest_boundary.SyntaxTests.test_restricted_export_and_consent_ui) ... ok
test_absent_not_claimed_clean (test_guest_browser_inventory.GuestBrowserInventoryTests.test_absent_not_claimed_clean) ... ok
test_mac_cache_separate_from_profile (test_guest_browser_inventory.GuestBrowserInventoryTests.test_mac_cache_separate_from_profile) ... ok
test_metadata_only_and_symlink_refusal (test_guest_browser_inventory.GuestBrowserInventoryTests.test_metadata_only_and_symlink_refusal) ... ok
test_guest_is_still_the_default_even_with_the_full_toolkit_present (test_owner_mode.OwnerModeTests.test_guest_is_still_the_default_even_with_the_full_toolkit_present) ... ok
test_owner_mode_needs_the_full_dashboard (test_owner_mode.OwnerModeTests.test_owner_mode_needs_the_full_dashboard) ... ok
test_owner_mode_serves_full_toolkit_with_same_request_checks (test_owner_mode.OwnerModeTests.test_owner_mode_serves_full_toolkit_with_same_request_checks) ... ok
test_declined_owner_consent_does_not_create_report (test_owner_review_runtime.OwnerReviewRuntimeTests.test_declined_owner_consent_does_not_create_report) ... ok
test_disposal_preflight_never_erases_fixture (test_owner_review_runtime.OwnerReviewRuntimeTests.test_disposal_preflight_never_erases_fixture) ... ok
test_menu_exits_on_end_of_input (test_owner_review_runtime.OwnerReviewRuntimeTests.test_menu_exits_on_end_of_input) ... ok
test_persistent_hash_only_case (test_owner_review_runtime.OwnerReviewRuntimeTests.test_persistent_hash_only_case) ... ok
test_vm_plan_is_printed_not_run (test_owner_review_runtime.OwnerReviewRuntimeTests.test_vm_plan_is_printed_not_run) ... ok
test_extracted_real_server_consent_denials_and_clean_shutdown (test_package_integration.ExtractedStartupTests.test_extracted_real_server_consent_denials_and_clean_shutdown) ... ok
test_missing_dashboard_stops_before_listener (test_package_integration.ExtractedStartupTests.test_missing_dashboard_stops_before_listener) ... ok
test_complete_reproducible_package_and_no_overwrite (test_package_integration.PackageTests.test_complete_reproducible_package_and_no_overwrite) ... ok
test_missing_input_fails_before_output (test_package_integration.PackageTests.test_missing_input_fails_before_output) ... ok
test_failed_unrecognized_and_timed_out_queries_are_unknown (test_scan_observations.ObservationTests.test_failed_unrecognized_and_timed_out_queries_are_unknown) ... ok
test_linux_missing_checks_do_not_claim_unencrypted_or_disabled (test_scan_observations.ObservationTests.test_linux_missing_checks_do_not_claim_unencrypted_or_disabled) ... ok
test_mac_missing_checks_never_become_disabled_findings (test_scan_observations.ObservationTests.test_mac_missing_checks_never_become_disabled_findings) ... ok
test_recognized_states (test_scan_observations.ObservationTests.test_recognized_states) ... ok
test_broadly_writable_install_folder_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_broadly_writable_install_folder_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_defender_cache_scan_eicar_test_file (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_defender_cache_scan_eicar_test_file) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_defender_cache_scan_harmless_file (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_defender_cache_scan_harmless_file) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_extra_action_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_extra_action_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_foreign_task_with_same_name_is_never_overwritten (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_foreign_task_with_same_name_is_never_overwritten) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_integrity_files_are_locked_while_they_load (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_integrity_files_are_locked_while_they_load) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_permissions_widened_after_registration_are_refused_at_run_time (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_permissions_widened_after_registration_are_refused_at_run_time) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
Download the official HitmanPro and Malwarebytes binaries and verify their ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_schedule_register_inspect_run_and_remove (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_schedule_register_inspect_run_and_remove) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_scheduled_defender_quickscan_runs_through_task_scheduler (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_scheduled_defender_quickscan_runs_through_task_scheduler) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_scheduled_mode_without_task_refuses (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_scheduled_mode_without_task_refuses) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_specific_other_account_with_write_access_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_specific_other_account_with_write_access_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_tampered_module_code_never_runs_before_the_integrity_check (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_tampered_module_code_never_runs_before_the_integrity_check) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_tampered_run_level_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_tampered_run_level_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_toolkit_file_changed_after_registration_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_toolkit_file_changed_after_registration_is_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_verified_vendor_handle_blocks_replacement (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_verified_vendor_handle_blocks_replacement) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_wrong_vendor_tampered_and_unsigned_files_are_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_wrong_vendor_tampered_and_unsigned_files_are_refused) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_every_loaded_module_is_covered_by_the_integrity_hash (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_every_loaded_module_is_covered_by_the_integrity_hash) ... ok
test_modules_load_only_after_the_task_hash_comparison (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_modules_load_only_after_the_task_hash_comparison) ... ok
test_scheduled_run_rechecks_permissions (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_scheduled_run_rechecks_permissions) ... ok
test_file_identity_is_bound_to_the_fixture_the_lab_created (test_windows_disposal_lab.DisposalLabTests.test_file_identity_is_bound_to_the_fixture_the_lab_created) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_gates_refuse_without_disposable_flag_or_acknowledgement (test_windows_disposal_lab.DisposalLabTests.test_gates_refuse_without_disposable_flag_or_acknowledgement) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_identity_record_cannot_be_reused_after_an_overwrite (test_windows_disposal_lab.DisposalLabTests.test_identity_record_cannot_be_reused_after_an_overwrite) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_refuses_anything_that_is_not_a_marked_synthetic_fixture (test_windows_disposal_lab.DisposalLabTests.test_refuses_anything_that_is_not_a_marked_synthetic_fixture) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain (test_windows_disposal_lab.DisposalLabTests.test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_lab_checks_identity_through_the_handle_that_writes (test_windows_disposal_lab.DisposalLabUnreachableTests.test_lab_checks_identity_through_the_handle_that_writes) ... ok
test_lab_is_not_loaded_by_any_toolkit_entry_point (test_windows_disposal_lab.DisposalLabUnreachableTests.test_lab_is_not_loaded_by_any_toolkit_entry_point) ... ok
test_preflight_keeps_erase_disabled (test_windows_disposal_lab.DisposalLabUnreachableTests.test_preflight_keeps_erase_disabled) ... ok
test_alternate_stream_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_alternate_stream_blocked) ... ok
test_cancel_and_missing_file (test_windows_disposal_preflight.DisposalPreflightTests.test_cancel_and_missing_file) ... ok
test_custom_cloud_sync_folders_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_custom_cloud_sync_folders_blocked) ... ok
test_hard_link_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_hard_link_blocked) ... ok
test_hidden_and_read_only_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_hidden_and_read_only_blocked) ... ok
test_junction_in_path_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_junction_in_path_blocked) ... ok
test_open_handle_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_open_handle_blocked) ... ok
test_outside_personal_folders_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_outside_personal_folders_blocked) ... ok
test_plain_file_reports_storage_and_stays_disabled (test_windows_disposal_preflight.DisposalPreflightTests.test_plain_file_reports_storage_and_stays_disabled) ... ok
test_protected_names_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_protected_names_blocked) ... ok
test_short_8dot3_name_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_short_8dot3_name_blocked) ... ok
test_subst_drive_alias_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_subst_drive_alias_blocked) ... ok
test_trailing_dot_and_device_prefix_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_trailing_dot_and_device_prefix_blocked) ... ok
test_guest_never_reopens_owner_and_both_run_side_by_side (test_windows_mode_isolation.ModeIsolationTests.test_guest_never_reopens_owner_and_both_run_side_by_side) ... ok
test_owner_never_reopens_guest (test_windows_mode_isolation.ModeIsolationTests.test_owner_never_reopens_guest) ... ok
test_same_mode_is_reopened_not_duplicated (test_windows_mode_isolation.ModeIsolationTests.test_same_mode_is_reopened_not_duplicated) ... ok
test_unlabelled_server_on_port_is_not_reopened (test_windows_mode_isolation.ModeIsolationTests.test_unlabelled_server_on_port_is_not_reopened) ... ok
test_privacy_and_security_shortcut_requests_are_accepted (test_windows_owner_integrations.OwnerSettingsShortcutTests.test_privacy_and_security_shortcut_requests_are_accepted) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
test_camera_and_microphone_in_use_are_reported_then_cleared (test_windows_owner_integrations.WatchModeCameraMicrophoneTests.test_camera_and_microphone_in_use_are_reported_then_cleared) ... skipped 'Only on a disposable Windows runner (PCST_DISPOSABLE_WINDOWS=1)'
Ran 85 tests in 41.659s
OK (skipped=26)
[command]"C:\Program Files\Git\bin\git.exe" version
git version 2.56.1.windows.2
===== job: powershell-policy =====
2Z Current runner version: '2.338.2'
Version: 20261207.648
Version: 20261207.335.1
[command]"C:\Program Files\Git\bin\git.exe" version
git version 2.56.1.windows.2
[command]"C:\Program Files\Git\bin\git.exe" -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
PASS: PowerShell parsing, all legacy route denials, consent and method policy. No OS actions executed.
PASS: guest browser inventory fixtures.
  PASS  Set-Service -StartupType Disabled
  PASS  sc.exe config start= disabled
  PASS  sc config with quotes
  PASS  registry Start = 4 (PowerShell)
  PASS  registry Start = 4 (reg.exe)
  PASS  service named in a list above the loop
  PASS  pipeline form
  PASS  case-insensitive
  PASS  backtick line continuation
  PASS  colon parameter syntax
  PASS  alias -ST
  PASS  alias -StartMode
  PASS  abbreviated -Startup
  PASS  numeric 4
  PASS  enum ::Disabled
  PASS  variable assigned far above
  PASS  registry -Value before -Name
  PASS  .NET Registry.SetValue
  PASS  reg.exe hex 0x4
  PASS  decoded code plus service change
  PASS  downloaded code naming a protected service
  PASS  encoded command plus sc config
  PASS  Travel Hardening services
  PASS  WPAD turned off the safe way
  PASS  set to Manual
  PASS  commented-out line
  PASS  similar but different service name
  PASS  Stop-Service is not persistent
  PASS  -Status Running is not a disable
  PASS  download without service changes
  PASS  variable naming an unprotected service
  PASS  Profiles\1 Travel Hardening.ps1
  PASS  Profiles\2 School Laptop.ps1
  PASS  Engine\Android Spyware Check.ps1
  PASS  Engine\Apple Spyware Check.ps1
  PASS  Engine\Browser Inventory.ps1
  PASS  Engine\Disposal Lab.ps1
  PASS  Engine\Guest Policy.ps1
  PASS  Engine\Hack Check.ps1
  PASS  Engine\Owner Disposal Policy.ps1
  PASS  Engine\Owner Review Policy.ps1
  PASS  Engine\Owner Security Review.ps1
  PASS  Engine\Recovery.ps1
  PASS  Engine\Rescue Link.ps1
  PASS  Engine\Toolkit Server.ps1
  PASS  Engine\Tweak Tool Audit.ps1
  PASS  Engine\Vendor Verification.ps1
  PASS  Engine\Verified Run.ps1
  PASS  Engine\Watch Library.ps1
  PASS  Engine\Watch Mode.ps1
  PASS  walks down to WinHttpAutoProxySvc
  PASS  each service listed once (cycles and repeats handled)
  PASS  a missing dependency is reported (deepest first)
  PASS  the disabled service is reported
  PASS  healthy chain has no break
  PASS  typical home laptop gets 192.168.250.0/24
  PASS  skips a used /24 and an overlapping /8
  PASS  a /16 covering 192.168.250.x is avoided
  PASS  nothing free returns null
  PASS  overlap check
  PASS  non-overlap check
  PASS  WinHttpAutoProxySvc is protected
  PASS  Wcmsvc is protected
  PASS  WlanSvc is protected
  PASS  Dhcp is protected
  PASS  Dnscache is protected
  PASS  NSI is protected
  PASS  WinHttpAutoProxySvc default is Manual
All Network Rescue tests passed.
  PASS  desktop app path decoded
  PASS  Store app name decoded
  PASS  in use = start set and stop is 0
  PASS  camera turning on is reported
  PASS  still on: no repeat event
  PASS  camera turning off is reported
  PASS  short use between two looks is caught
  PASS  never used: nothing
  PASS  approved signed app: log only
  PASS  signed but not approved: notify
  PASS  unsigned program: high
  PASS  file gone (app updated): medium, not high
  PASS  user-approved by file name
  PASS  signed browser to the internet: info
  PASS  incoming connection from the internet: high
  PASS  incoming from the home network: info
  PASS  remote-control tool connected: high
  PASS  program in Temp talking out: high
  PASS  unsigned program talking out: high
  PASS  program updated while running: medium
  PASS  listening only on this PC: not flagged
  PASS  unsigned program opens a port to the network: high
  PASS  signed program opening a port: low
  PASS  carrier-grade NAT counts as local
  PASS  public address is not local
  PASS  mapped IPv4 local address
  PASS  address inside a range
  PASS  first address of a range
  PASS  last address of a range
  PASS  gap between ranges: unknown
  PASS  IPv4-mapped IPv6
  PASS  IPv6: unknown, no error
  PASS  no data: unknown, no error
  PASS  removed item detected
  PASS  new startup program: medium
  PASS  Defender turned off: high
  PASS  network service disabled (the Wi-Fi incident): high
  PASS  new admin account: high
  PASS  Microsoft task changed: info
  PASS  categories can be skipped
  PASS  no change: nothing reported
  PASS  first alert shows
  PASS  same alert within an hour is quiet
  PASS  a different alert still shows
  PASS  same alert again after an hour
  PASS  camera starts within 60 s are grouped
  PASS  camera debounce continues from the last reported start
  PASS  no camera events gives nothing
  PASS  new microphone user detected
  PASS  microphone release detected
  PASS  signed Windows program is log-only
  PASS  unsigned file in Windows folder is still High
  PASS  updated Store app is Low
  PASS  vanished program outside WindowsApps is Medium
All Watch Mode tests passed.
PASS: owner disposal policy fixture.
PASS: owner review policy fixtures (Defender outcomes, storage capability, protected paths, lab isolation, hash lookup, vendor signers, analysis cases, VM plan).
[command]"C:\Program Files\Git\bin\git.exe" version
git version 2.56.1.windows.2
===== job: preview-package =====
9Z Current runner version: '2.338.2'
Version: 20261111.635
Version: 20261129.15.1
[command]/usr/bin/git version
git version 2.56.1
[command]/usr/bin/git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
[command]/usr/bin/git version
git version 2.56.1
===== job: windows-integration =====
6Z Current runner version: '2.338.2'
Version: 20261207.648
Version: 20261207.335.1
[command]"C:\Program Files\Git\bin\git.exe" version
git version 2.56.1.windows.2
[command]"C:\Program Files\Git\bin\git.exe" -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin +8cfc0688eadaafb1044d01b52fd64b8bff14b5be:refs/remotes/origin/security/hardening-2026-12
                        "path":  "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\CurrentVersion\\MpCmdRun.exe",
test_alternate_stream_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_alternate_stream_blocked) ... ok
test_cancel_and_missing_file (test_windows_disposal_preflight.DisposalPreflightTests.test_cancel_and_missing_file) ... ok
test_custom_cloud_sync_folders_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_custom_cloud_sync_folders_blocked) ... ok
test_hard_link_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_hard_link_blocked) ... ok
test_hidden_and_read_only_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_hidden_and_read_only_blocked) ... ok
test_junction_in_path_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_junction_in_path_blocked) ... ok
test_open_handle_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_open_handle_blocked) ... ok
test_outside_personal_folders_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_outside_personal_folders_blocked) ... ok
test_plain_file_reports_storage_and_stays_disabled (test_windows_disposal_preflight.DisposalPreflightTests.test_plain_file_reports_storage_and_stays_disabled) ... ok
test_protected_names_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_protected_names_blocked) ... ok
test_short_8dot3_name_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_short_8dot3_name_blocked) ... ok
test_subst_drive_alias_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_subst_drive_alias_blocked) ... ok
test_trailing_dot_and_device_prefix_blocked (test_windows_disposal_preflight.DisposalPreflightTests.test_trailing_dot_and_device_prefix_blocked) ... ok
Ran 13 tests in 24.999s
OK
test_broadly_writable_install_folder_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_broadly_writable_install_folder_is_refused) ... ok
test_defender_cache_scan_eicar_test_file (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_defender_cache_scan_eicar_test_file) ... ok
test_defender_cache_scan_harmless_file (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_defender_cache_scan_harmless_file) ... ok
test_extra_action_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_extra_action_is_refused) ... ok
test_foreign_task_with_same_name_is_never_overwritten (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_foreign_task_with_same_name_is_never_overwritten) ... ok
test_integrity_files_are_locked_while_they_load (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_integrity_files_are_locked_while_they_load) ... ok
test_permissions_widened_after_registration_are_refused_at_run_time (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_permissions_widened_after_registration_are_refused_at_run_time) ... ok
Download the official HitmanPro and Malwarebytes binaries and verify their ... ok
test_schedule_register_inspect_run_and_remove (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_schedule_register_inspect_run_and_remove) ... ok
test_scheduled_defender_quickscan_runs_through_task_scheduler (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_scheduled_defender_quickscan_runs_through_task_scheduler) ... ok
test_scheduled_mode_without_task_refuses (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_scheduled_mode_without_task_refuses) ... ok
test_specific_other_account_with_write_access_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_specific_other_account_with_write_access_is_refused) ... ok
test_tampered_module_code_never_runs_before_the_integrity_check (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_tampered_module_code_never_runs_before_the_integrity_check) ... ok
test_tampered_run_level_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_tampered_run_level_is_refused) ... ok
test_toolkit_file_changed_after_registration_is_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_toolkit_file_changed_after_registration_is_refused) ... ok
test_verified_vendor_handle_blocks_replacement (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_verified_vendor_handle_blocks_replacement) ... ok
test_wrong_vendor_tampered_and_unsigned_files_are_refused (test_windows_disposable_integration.DisposableWindowsIntegrationTests.test_wrong_vendor_tampered_and_unsigned_files_are_refused) ... ok
test_every_loaded_module_is_covered_by_the_integrity_hash (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_every_loaded_module_is_covered_by_the_integrity_hash) ... ok
test_modules_load_only_after_the_task_hash_comparison (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_modules_load_only_after_the_task_hash_comparison) ... ok
test_scheduled_run_rechecks_permissions (test_windows_disposable_integration.ScheduledBootstrapOrderTests.test_scheduled_run_rechecks_permissions) ... ok
Ran 20 tests in 174.347s
OK
Users rights on install folder: Modify, Synchronize
ry | 2 Scan one browser cache with Defender
3 Schedule review/Defender QuickScan | 4 Schedule status | 5 Remove schedule
6 Defender detection history and quarantine | 7 Persistent VM isolation review | 8 Secure disposal preflight
Custom Defender scan requests DisableRemediation; Defender real-time protection may still act independently. No cache is cleared by the toolkit.
Defender scanner verified: signed by Microsoft Corporation, SHA-256 eadb987d2174f22715f36e5c2c9f5b25ae3a6cf82425e963d0270534f0ce7ae4.
WARNING: Defender reported one or more detections. Open Windows Security > Protection history to review them. The 
1 Status and browser inventory | 2 Scan one browser cache with Defender
3 Schedule review/Defender QuickScan | 4 Schedule status | 5 Remove schedule
6 Defender detection history and quarantine | 7 Persistent VM isolation review | 8 Secure disposal preflight
1 Status and browser inventory | 2 Scan one browser cache with Defender
3 Schedule review/Defender QuickScan | 4 Schedule status | 5 Remove schedule
6 Defender detection history and quarantine | 7 Persistent VM isolation review | 8 Secure disposal preflight
Custom Defender scan requests DisableRemediation; Defender real-time protection may still act independently. No cache is cleared by the toolkit.
Defender scanner verified: signed by Microsoft Corporation, SHA-256 eadb987d2174f22715f36e5c2c9f5b25ae3a6cf82425e963d0270534f0ce7ae4.
Defender reported no detections in the selected folder. This covers known signatures only, at this moment.
1 Status and browser inventory | 2 Scan one browser cache with Defender
3 Schedule review/Defender QuickScan | 4 Schedule status | 5 Remove schedule
6 Defender detection history and quarantine | 7 Persistent VM isolation review | 8 Secure disposal preflight
Lock while loading: {'write': 'denied', 'read': 'allowed', 'folder': 'denied', 'rename': 'denied'}
Registered task: {"execute": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "runLevel": "Limited", "actions": 1, "description": "PC Security Toolkit owner opt-in review; visible, current user only. [pcst-integrity sha256=e5bfde1e64a6e65c3039acaedd96c1093746cedead05dee5a2ca5e7d21c305be]", "logon": "Interactive", "args": "-NoProfile -NonInteractive -File \"C:\\Users\\runneradmin\\AppData\\Local\\Temp\\PCST integration mag3x37l\\Toolkit\\Engine\\Owner Security Review.ps1\" -Action ScheduledReview", "interval": 7}
Task Scheduler run: {"result": "0x0", "lastRun": "12/16/2026 16:55:00", "state": "Ready"}
Task Scheduler run: {"result": "0x0", "lastRun": "12/16/2026 16:55:22", "state": "Ready"}
Scheduled QuickScan report state: command_completed_review_defender_history
Task Scheduler run: {"result": "0x3", "lastRun": "12/16/2026 16:56:23", "state": "Ready"}
test_file_identity_is_bound_to_the_fixture_the_lab_created (test_windows_disposal_lab.DisposalLabTests.test_file_identity_is_bound_to_the_fixture_the_lab_created) ... ok
test_gates_refuse_without_disposable_flag_or_acknowledgement (test_windows_disposal_lab.DisposalLabTests.test_gates_refuse_without_disposable_flag_or_acknowledgement) ... ok
test_identity_record_cannot_be_reused_after_an_overwrite (test_windows_disposal_lab.DisposalLabTests.test_identity_record_cannot_be_reused_after_an_overwrite) ... ok
test_refuses_anything_that_is_not_a_marked_synthetic_fixture (test_windows_disposal_lab.DisposalLabTests.test_refuses_anything_that_is_not_a_marked_synthetic_fixture) ... ok
test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain (test_windows_disposal_lab.DisposalLabTests.test_synthetic_fixture_is_overwritten_and_removed_and_other_copies_remain) ... ok
test_lab_checks_identity_through_the_handle_that_writes (test_windows_disposal_lab.DisposalLabUnreachableTests.test_lab_checks_identity_through_the_handle_that_writes) ... ok
test_lab_is_not_loaded_by_any_toolkit_entry_point (test_windows_disposal_lab.DisposalLabUnreachableTests.test_lab_is_not_loaded_by_any_toolkit_entry_point) ... ok
test_preflight_keeps_erase_disabled (test_windows_disposal_lab.DisposalLabUnreachableTests.test_preflight_keeps_erase_disabled) ... ok
Ran 8 tests in 41.892s
OK
Lab overwrite result: {"capability": "unsupported", "logicalOverwriteVerified": true, "refused": [], "limits": "The storage type could not be verified (virtual disk, USB bridge, RAID, Storage Spaces or missing driver data). No method is offered on unverified media.", "ok": true, "bus": "SAS", "bytesOverwritten": 196625, "removed": true, "physicalRemovalVerified": false, "media": "Unspecified"}
test_privacy_and_security_shortcut_requests_are_accepted (test_windows_owner_integrations.OwnerSettingsShortcutTests.test_privacy_and_security_shortcut_requests_are_accepted) ... ok
test_camera_and_microphone_in_use_are_reported_then_cleared (test_windows_owner_integrations.WatchModeCameraMicrophoneTests.test_camera_and_microphone_in_use_are_reported_then_cleared) ... ok
Ran 2 tests in 12.716s
OK
Owner shortcut API responses (launch requests, not verified windows): {"camera": [200, true, "requested", false, "Launch request handed to Windows. The toolkit cannot confirm that a window opened; if nothing appears, open it from the Start menu."], "microphone": [200, true, "requested", false, "Launch request handed to Windows. The toolkit cannot confirm that a window opened; if nothing appears, open it from the Start menu."], "location": [200, true, "requested", false, "Launch request handed to Windows. The toolkit cannot confirm that a window opened; if nothing appears, open it from the Star
test_guest_never_reopens_owner_and_both_run_side_by_side (test_windows_mode_isolation.ModeIsolationTests.test_guest_never_reopens_owner_and_both_run_side_by_side) ... ok
test_owner_never_reopens_guest (test_windows_mode_isolation.ModeIsolationTests.test_owner_never_reopens_guest) ... ok
test_same_mode_is_reopened_not_duplicated (test_windows_mode_isolation.ModeIsolationTests.test_same_mode_is_reopened_not_duplicated) ... ok
test_unlabelled_server_on_port_is_not_reopened (test_windows_mode_isolation.ModeIsolationTests.test_unlabelled_server_on_port_is_not_reopened) ... ok
Ran 4 tests in 4.661s
OK
[command]"C:\Program Files\Git\bin\git.exe" version
git version 2.56.1.windows.2
```
