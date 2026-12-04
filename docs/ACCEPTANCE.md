# ACCEPTANCE.md — v3 specification §8 traceability

Her satırdaki test adı depoda vardır (`tests/unit/test_a5_acceptance.py` bunu denetler). "E2E" =
konteyner ortamında uçtan uca, [VERIFIED_FACTS.md](VERIFIED_FACTS.md) kimliğiyle. **Gerçek sunucuda
doğrulanan satır yoktur.**

## Fixtures

| Senaryo | Otomatik test | E2E |
|---|---|---|
| Eski paketli Debian/Ubuntu/RHEL toplayıcı çıktısı | `test_parse_real_outputs`, `test_sbom_structure_for_each_family`, `test_rhel_statuses_map_without_esm_rule` | A3-9 |
| Backport'lu paket yanlış zafiyetli çıkmaz | `test_backported_debian_fix_is_not_reported_for_the_patched_package_by_either_engine` | A3-5, A5 doğruluk |
| Birden çok kernel | `test_deb_old_kernels_are_ignored_running_kept_meta_kept`, `test_rpm_old_kernels_ignored_by_version_release_arch` | |
| Düzeltmesi olmayan CVE | `test_fix_status_mapping`, `test_grype_parser_skips_cpe_only_and_language_matches_and_maps_states` | A3 |
| EOL işletim sistemi | `test_eol_status`, `test_scan_creates_host_findings_with_os_eol_and_clears_raw` | |
| 3. parti depo paketi (NOT_ASSESSED) | `test_third_party_packages_are_excluded_and_listed_not_assessed`, `test_unmapped_runtime_packages_are_reported_not_assessed` | A3 |
| İmaj: registry'den gelen | `test_same_digest_on_three_hosts_and_a_repo_is_pulled_and_scanned_once` | A2-1 |
| İmaj: yerel build | `test_unverified_or_local_images_are_never_pulled`, `test_local_build_image_names_are_never_resolved_against_a_registry` | A2-6 |
| İmaj: çok mimarili | `test_evaluate_manifest_index_picks_platform_and_fetches_child` | A2-1, A2-5 |
| İmaj: çok büyük | `test_evaluate_manifest_rejects`, `test_definitive_registry_errors_become_not_assessed_with_reason` | |
| İmaj: tar symlink / path traversal | `test_hostile_members_are_rejected` (arşiv yolu) | A2-4 (registry imajı) |
| Yalnız GHSA (CVE'siz) advisory | `test_advisory_without_cve_id_is_kept` | |
| Aynı digest 3 sunucuda (fan-out) | `test_same_digest_on_three_hosts_and_a_repo_is_pulled_and_scanned_once` | |
| İmaj güncellenince `IMAGE_NOT_RUNNING` | `test_redeploy_closes_old_digest_as_not_running_and_new_digest_gets_own_findings` | A2-3 |
| Envanter başarısızken kapanış yok | `test_failed_or_untrusted_inventory_never_closes` | A2-3 |

## Errors and attacks

| Senaryo | Otomatik test | E2E |
|---|---|---|
| Boş ama exit 0 toplayıcı çıktısı | `test_collect_failure_modes`, `test_poisoned_collector_output_never_resolves_findings` | |
| Paket sayısında ani çöküş | `test_repeated_package_collapse_never_becomes_the_baseline` | |
| Bozuk / zehirli şema | `test_poisoned_or_malformed_output_is_rejected`, `test_v2_rejects` | |
| Aşırı büyük çıktı | `test_oversized_output_is_cut_off_without_buffering_it`, `test_database_rejects_oversized_raw_payload_even_from_executor` | |
| ReDoS payload'lu ad | `test_adversarial_text_is_processed_in_bounded_time` | |
| XSS payload'lı paket / imaj / container adı | `test_untrusted_text_is_escaped_everywhere`, `test_pages_separate_exact_and_approximate_sources_and_list_not_assessed` | A4-3 |
| Bayat advisory DB | `test_stale_db_is_partial_never_resolves_but_records_new`, `test_missing_or_stale_second_database_is_partial`, `test_stale_trivy_db_never_resolves_but_still_records_new_findings` | A3-7 |
| SSH zaman aşımı / kopma | `test_collect_timeout_terminates_ssh_and_its_children`, `test_collect_failure_modes` | A2-3 |
| Yanlış host anahtarı reddedilir | `test_collect_failure_modes`, `test_expected_fingerprint_must_match_onboarding_mitm_guard` | A1 |
| Kill-switch | `test_kill_switch_blocks_claims_cancels_claimed_and_stops_running_session`, `test_kill_switch_event_interrupts_a_running_session` | A1 |
| Wrapper'a argüman / ortam enjeksiyonu | `test_wrapper_rejects_every_argument`, `test_wrapper_ignores_injected_environment_and_never_passes_unvalidated_ids`, `test_collector_ignores_arguments_and_original_command` | A1 |
| Executor'dan internete çıkış engelli | `test_executor_has_no_route_to_internet_and_no_superuser_credentials` | A1 |
| Worker ağsız | `test_worker_has_no_network_and_no_privileges` | A2-4, A3-2 |

## Acceptance criteria

| Kriter | Kanıt | Durum |
|---|---|---|
| Tüm testler geçer | test paketi | [A5_REPORT.md](A5_REPORT.md) |
| Container'a komut gönderilmediği host kaydından doğrulanır | `test_collector_and_wrapper_never_mutate_host_or_containers`; A1 (dockerd günlüğünde yalnız GET/HEAD); `pilot-check.sh events` / `footprint` | Konteynerde ✓, **gerçek sunucuda bekliyor** |
| Toplayıcı sonrası yeni dosya / süreç kalmaz | A1, A2-10; `pilot-check.sh footprint` | Konteynerde ✓ (init'siz hedefte ölü `sshd` kaydı), **gerçek sunucuda bekliyor** |
| Egress testi geçer | `test_egress_override_isolates_orchestrator`, `test_leaked_name_is_detected_in_every_encoding`, `test_every_outbound_call_site_is_known_to_the_audit`; otomatik denetim [EGRESS_REPORT.md](EGRESS_REPORT.md) A5 | ✓ (sentetik veri; kapsam dışı yollar raporda) |
| RHEL kapısı varsayılan kapalı | `test_rhel_gate_is_closed_by_default`, `test_rhel_gate_blocks_prod_matching_and_keeps_the_inventory` | ✓ |
