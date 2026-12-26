# Security hardening

Tested on local processes only, on 26 December 2026 (Windows, Python 3.12, uvicorn 0.58.0, httptools 0.9.0, h11 0.16.0). The deployed sites were not tested. Tests are in `tests/test_hardening.py` unless another file is named.

## What you should know first

- **The online scanner is public.** Anyone who can open the website can scan as a guest, and nothing of a guest is kept. With a hosted database configured, visitors can also register; then their finished results (not the firmware) are saved for that account only. It checks the browser's `Origin`, limits rates, and deletes each upload after the scan.
- **The API key is off by default.** It is checked only when `AICUXORA_API_KEY` is set. The local API also has user accounts, on by default (`FIRMSCOPE_REQUIRE_LOGIN`); their tests are in `tests/test_auth.py`, and in `tests/test_hosted_accounts.py` for the online scanner.
- The `Origin` check stops other websites, not scripts: a program can send any `Origin` it likes.

## Attacks

| Attack | Applies? | Protection | Test |
|---|---|---|---|
| 52-character username cut off (bcrypt style) | Login exists | Passwords are hashed with scrypt, which does not truncate; usernames are limited to 3-32 ASCII characters (`api/auth.py`). Long API keys are compared whole. | `tests/test_auth.py`, `test_api_key_wrong_long_and_non_ascii` |
| Unicode clone of a username | Login exists | The raw name must be plain ASCII before anything is lowered; upper and lower case are one account, enforced by a UNIQUE constraint. Similar ASCII names such as `a.b` and `a_b` are different accounts. | `test_look_alike_names_are_refused`, `test_simultaneous_registrations_have_one_winner` |
| Password guessing | Login exists | Failed logins are counted in the database per address, per name and per pair (online: per name, and per address with a wide limit). A browser that signed in before has its own limit, so an attacker cannot lock it out. | `test_guessing_is_limited_and_ignores_forged_addresses`, `test_guessing_from_many_addresses_does_not_lock_out_a_known_browser` |
| Predictable tokens | Login exists | Sessions and tickets are 32 bytes from `secrets`; only their SHA-256 is stored. Scan ids are random too, but never the only protection. | `test_only_hashes_are_stored_and_nothing_is_logged` |
| Guessing by timing | Login exists | Unknown names cost one scrypt run like known ones; tokens are looked up by hash; keys and hashes are compared in constant time | `test_unknown_user_and_wrong_password_look_the_same` |
| Reading other users' data | Yes | SQLite has no row-level security, so each query names the owner. Another user's id answers exactly like an unknown one. New `/api` routes need a session by default. | `test_every_id_route_answers_as_if_a_foreign_id_did_not_exist`, `test_two_users_over_every_route` |
| Padding oracle on cookies | No: a cookie holds only a random token, nothing encrypted or signed | An altered cookie is signed out, always with the same answer | `test_altered_cookies_are_simply_signed_out` |
| Requests from another website (CSRF) | Login exists | `SameSite=Strict` cookie, `X-FirmScope` header and `Origin` check on every change | `test_changes_need_the_header_and_an_allowed_origin` |
| SAML forging, Microsoft login spoofing | No: there is no SAML or Microsoft sign-in | None needed | `test_there_is_no_saml_graphql_or_jwt_endpoint` |
| Guessing codes of two-step sign-in, also through GraphQL aliases | Optional MFA exists; there is no GraphQL | A code is checked only after the right password. Five wrong codes in five minutes per account, counted in the database before the check, from any address. | `tests/test_mfa.py`: `test_guessing_codes_is_limited_from_any_address` |
| Replaying a code | Optional MFA exists | Each 30-second step is accepted once, in one database statement; recovery codes are deleted when used | `tests/test_mfa.py`: `test_a_code_works_once_also_in_parallel`, `test_a_recovery_code_works_once_and_only_for_its_account` |
| JWT signed with the public key | No: no JWT is issued or accepted (JWTs inside firmware are only reported) | None needed | same |
| Regex freeze (ReDoS) | Yes, it was open | Quadratic patterns rewritten | `test_hostile_text_does_not_freeze_a_regex`, `test_rewritten_regexes_still_detect` |
| Request smuggling | Yes | uvicorn's parsers reject conflicting lengths; `api/security.py` also allows only `Transfer-Encoding: chunked` | `test_ambiguous_framing_is_refused_on_the_wire` |
| Cache poisoning with headers | Yes | `Cache-Control: no-store`, `Vary: Origin`; no address is built from forwarding headers; optional `FIRMSCOPE_ALLOWED_HOSTS` | `test_security_headers_on_answers_errors_and_cors`, `test_forwarding_headers_do_not_change_the_answer`, `test_host_check_is_off_by_default_and_configurable` |
| Oversized or odd input | Yes | Limits on path (512 B), query (2 KB), headers (32 KB), non-upload bodies (64 KB), password (1024), online header (16 KB); file names cleaned | `test_oversized_requests_are_refused`, `test_crlf_and_control_characters_in_file_names` |
| WebSocket hijacking | Yes (already checked) | A foreign, `null` or missing `Origin` is closed with 1008 before any data is read | `test_foreign_websocket_origin_is_closed_before_any_data` |
| XXE | No XML parser is used in `api/` or `engine/` (LIEF is used on ELF files only) | None needed | `test_no_xml_parser_and_no_dynamic_code_in_the_application` |
| Code in templates (SSTI) and script injection | Yes | Fixed template files, autoescaping, firmware text passed only as values | `test_firmware_text_is_plain_text_in_both_reports` |
| Huge client-supplied comparison | Yes | 5000 findings and 5000 components per scan, 16 MB unpacked | `test_online_comparison_refuses_an_oversized_document` |
| Prototype pollution | Frontend review found no merge of server or firmware keys into shared objects; no test | None needed | none |
| Rate-limit evasion | Yes | Forwarding headers ignored (only Vercel's own header on Vercel); IPv6 grouped by /64; path variants share a count | `tests/test_rate_limit.py`, `test_forged_forwarded_address_does_not_reset_the_rate_limit_on_the_wire` |
| Reading files through ids or archive links | Yes | Ids never become paths without a stored record; links in archives are refused or skipped | `test_scan_ids_and_report_formats_cannot_leave_their_place`, `test_zip_symlink_cannot_point_outside_the_extraction_folder`, `tests/test_security.py` |

## Limits

- Rate limits are held in memory, per process (limits for failed logins are in the database). On a serverless host each instance counts on its own, and an attacker with many addresses gets many counts.
- Behind a proxy of your own, set `FORWARDED_ALLOW_IPS` to its address; otherwise every visitor through a local proxy shares one count.
- With the `h11` parser (installs from `requirements.txt` use `httptools` instead), identical duplicate lengths, folded headers and bare line feeds are accepted.
- YARA rules were not rewritten; each match call has a 5 second timeout.
- Accounts have no password recovery and no email check. Two-step sign-in is optional. Its key has to be readable by the server, so it is stored as it is; recovery codes are hashed. Someone who already knows the password can block codes for that account for five minutes at a time.
- Anyone who can reach the page can register, and registering shows whether a name is taken.
- The first account to register takes over scans from before accounts existed, so register it yourself before others can reach the server.
- The website's own headers are set in `frontend/vercel.json`; the headers above are those of the API.
