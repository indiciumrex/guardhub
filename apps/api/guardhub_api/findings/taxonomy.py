"""Standard identifiers for GuardHub findings (admin Findings & Risk view).

- CWE: the weakness class of each finding kind (MITRE CWE ids).
- CVSS: an INDICATIVE v3.1 base vector for the typical case of the finding kind, so findings can
  be sorted and compared with other tools. It is not a measurement of the customer's site: the
  site's real impact depends on what the page does. GuardHub's own severity (from the scanner's
  rules) stays the source of truth for the score.
- CVE: only where the scanner reported advisory ids (dependency_vulns, js_libraries).

Keys are check ids, or "check_id/finding_key" when one finding kind differs from its check.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pydantic import BaseModel


@dataclass(frozen=True, slots=True)
class _Entry:
    cwe: tuple[int, ...]
    cvss: str  # CVSS:3.1 base vector (indicative)
    score: float  # its base score


# (CWE ids, indicative vector, base score)
_BY_CHECK: dict[str, _Entry] = {
    "exposed_env": _Entry((538, 200), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "exposed_env/cloud_credentials_exposed": _Entry(
        (798, 538), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8
    ),
    "exposed_files": _Entry((530, 538), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    # the secret files merged from exposed_env (check-ids.json "retired_into"): same entries as before
    "exposed_files/env_file_exposed": _Entry((538, 200), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "exposed_files/git_repository_exposed": _Entry(
        (538, 200), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5
    ),
    "exposed_files/cloud_credentials_exposed": _Entry(
        (798, 538), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8
    ),
    "exposed_files/source_map_exposed": _Entry((540,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "exposed_files/ds_store_exposed": _Entry((538,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "exposed_files/default_page_exposed": _Entry(
        (1188,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0
    ),
    "exposed_files/vcs_metadata_exposed": _Entry(
        (527, 538), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5
    ),
    "exposed_files/api_docs_exposed": _Entry((200,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "exposed_files/ci_config_exposed": _Entry(
        (540, 538), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3
    ),
    "exposed_files/phpinfo_exposed": _Entry((497, 200), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "security_headers": _Entry((693,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),
    "security_headers/hsts_missing": _Entry((319,), "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 3.7),
    "security_headers/clickjacking_unprotected": _Entry(
        (1021,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3
    ),
    "security_headers/cookie_flags_missing": _Entry(
        (614, 1004), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1
    ),
    "tls_cert": _Entry((295,), "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", 6.8),
    "tls_cert/https_unavailable": _Entry((319,), "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 8.1),
    "tls_cert/http_not_redirected": _Entry((319,), "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 3.7),
    "tls_cert/cert_expiring_soon": _Entry((298,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L", 3.7),
    "tls_cert/legacy_tls_supported": _Entry((327,), "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.1),
    "tls_config": _Entry((327,), "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.1),
    "tls_config/chain_incomplete": _Entry((295,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L", 3.7),
    "tls_config/cert_weak_key": _Entry((326,), "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.3),
    "tls_depth": _Entry((295,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    "open_admin": _Entry((284, 200), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", 8.2),
    "open_admin/debug_console_exposed": _Entry(
        (489, 94), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8
    ),
    "open_admin/admin_login_exposed": _Entry((1220,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    "open_admin/metrics_exposed": _Entry((200,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "default_creds": _Entry((1188, 1392), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    # merged into open_admin (check-ids.json "retired_into"): the moved keys keep their entries
    "open_admin/installer_exposed": _Entry((1188, 1392), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "open_admin/setup_wizard_exposed": _Entry(
        (1188, 1392), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8
    ),
    "open_admin/default_login_product": _Entry(
        (1188, 1392), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8
    ),
    "open_admin/jupyter_open": _Entry((306, 284), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "open_admin/jupyter_login_exposed": _Entry((1188,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", 4.8),
    "info_leak": _Entry((200,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "info_leak/stack_trace_exposed": _Entry((209,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "info_leak/debug_mode_enabled": _Entry((489, 215), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "info_leak/directory_listing_enabled": _Entry(
        (548,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3
    ),
    "http_hardening": _Entry((942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9),
    "dns_email": _Entry((290,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", 3.1),
    "dns_email/open_resolver": _Entry((406,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:L", 5.8),
    "dns_email/zone_transfer_open": _Entry((200,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "dns_depth": _Entry((350, 290), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", 3.1),
    # RFC 8624: SHA-1 is retired for DNSSEC signing and delegation; forging needs a chosen-prefix collision.
    "dns_depth/dnssec_weak_algorithm": _Entry((327,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", 3.1),
    "subdomain_takeover": _Entry((350,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    "dependency_vulns": _Entry((1395,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", 7.3),
    "js_libraries": _Entry((1395,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    "repo_secrets": _Entry((798,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    "repo_secrets/test_mode_secret": _Entry((798,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "js_secrets": _Entry((798, 540), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    "js_secrets/test_secret_in_javascript": _Entry(
        (798,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3
    ),
    "header_quality": _Entry((693,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    # merged from http_hardening (check-ids.json "retired_into"): the moved keys keep its entry
    "header_quality/cors_any_origin_with_credentials": _Entry(
        (942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9
    ),
    "header_quality/cors_null_origin_with_credentials": _Entry(
        (942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9
    ),
    "header_quality/cors_lookalike_origin_with_credentials": _Entry(
        (942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9
    ),
    "header_quality/cors_subdomain_with_credentials": _Entry(
        (942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9
    ),
    "header_quality/cors_http_origin_with_credentials": _Entry(
        (942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9
    ),
    "header_quality/csp_ineffective": _Entry((942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9),
    "header_quality/xfo_ineffective": _Entry((942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9),
    "header_quality/referrer_policy_unsafe_url": _Entry(
        (942, 693), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", 5.9
    ),
    "cookie_depth": _Entry((565, 1275), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    # SameSite=None without Secure: the cookie is rejected (no SameSite protection and no Secure).
    "cookie_depth/cookie_samesite_none_insecure": _Entry(
        (1275, 614), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1
    ),
    # Unrecognised SameSite value: browsers fall back to Lax, so the intended policy is lost.
    "cookie_depth/cookie_samesite_invalid": _Entry(
        (1275,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1
    ),
    "content_signals": _Entry((319, 829), "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 3.7),
    "content_signals/sri_missing": _Entry((353, 829), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7),
    "source_maps": _Entry((540,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "compute_console": _Entry((306, 284), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "compute_console/jupyter_login_exposed": _Entry(
        (1188,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", 4.8
    ),
    # Supabase service_role / secret key in browser code: bypasses Row Level Security (full read,
    # write and delete of the project's data); an account access token controls every project.
    # Hasura's admin secret bypasses every permission of the GraphQL API.
    "baas_config/hasura_admin_secret_exposed": _Entry(
        (798, 200), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8
    ),
    "baas_config": _Entry((798, 540), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "cloud_storage": _Entry((732, 200), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "cloud_storage/bucket_listing_public_empty": _Entry(
        (732,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3
    ),
    "graphql_exposure": _Entry((200,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    # Error messages that name real fields: information exposure through an error message.
    "graphql_exposure/graphql_field_suggestions": _Entry(
        (209, 200), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3
    ),
    # A development IDE left wired to the live API.
    "graphql_exposure/graphql_ide_exposed": _Entry(
        (489,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3
    ),
    # No weakness in itself: reports about real ones reach nobody (insufficient documentation of
    # the security contact), so no confidentiality, integrity or availability impact.
    "security_txt": _Entry((1059,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    # A service that does anything for anyone: no authentication for a critical function.
    "exposed_services": _Entry((306, 284), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    # A cache: its entries can be read and replaced, the host is not taken over.
    "exposed_services/memcached_open": _Entry((306,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", 8.6),
    # Content signed with a published key: anyone can write a valid session or token (AC:H, they
    # still have to know what the site expects in it).
    "weak_signing_keys": _Entry((1394, 321), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    # Only the signature around a random session id: the id itself still has to be known.
    "weak_signing_keys/session_id_key_known": _Entry(
        (1394,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", 3.7
    ),
    # Facts about the site handed to anyone: names, the version, an old login interface.
    "cms_exposure": _Entry((200,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    "cms_exposure/wp_xmlrpc_reachable": _Entry((1125,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    "cms_exposure/wp_debug_log_exposed": _Entry(
        (532, 538), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3
    ),
    # A password anyone on the visitor's network can read.
    "form_security": _Entry((319, 523), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    # It stays in the browser history, server logs and the Referer header.
    "form_security/password_in_url": _Entry((598,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    "form_security/form_action_insecure": _Entry((319,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),
    # A login server's private signing key in its public key set: anyone can sign in as anyone.
    "oidc_config/oidc_private_key_published": _Entry(
        (522, 321), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1
    ),
    "oidc_config/oidc_weak_signing_key": _Entry((326,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    # Needs a position on the network between the visitor (or the app) and the server.
    "oidc_config": _Entry((319,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.3),
    # One protection fewer; the attacker must also get hold of the login request.
    "oidc_config/oidc_pkce_s256_missing": _Entry((757,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    # Listed, not proved accepted: whoever is accepted with an unsigned assertion acts as that client.
    "oidc_config/oidc_alg_none_advertised": _Entry(
        (347,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", 4.8
    ),
    # Old algorithms: only a client that still asks for them gets them.
    "ssh_config": _Entry((327,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    "ssh_config/ssh_protocol_1_enabled": _Entry((327,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    # CVE-2023-48795, as scored by NVD.
    "ssh_config/ssh_terrapin_vulnerable": _Entry((354,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N", 5.9),
    # A lapsed domain takes the whole site and its e-mail with it; whoever registers it next gets both.
    "domain_registration": _Entry((672,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
    "domain_registration/domain_expiring_soon": _Entry(
        (672,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9
    ),
    "domain_registration/domain_transfer_lock_missing": _Entry(
        (693,), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", 3.1
    ),
    # Whoever registers the domain runs code in every visitor's browser, as with stored XSS.
    "third_party_scripts": _Entry((829, 672), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", 9.3),
    # Not yet possible: the registry still holds the domain for some days.
    "third_party_scripts/script_domain_lapsing": _Entry(
        (829, 672), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N", 8.0
    ),
    # A stylesheet or frame cannot run script in the page: it rewrites what visitors see and reads
    # parts of it through CSS, or shows a fake form inside the page.
    "third_party_scripts/resource_domain_unregistered": _Entry(
        (829, 672), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1
    ),
    "third_party_scripts/resource_domain_lapsing": _Entry(
        (829, 672), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7
    ),
    "active_xss": _Entry((79,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    "active_sqli": _Entry((89,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "active_path_traversal": _Entry((22,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "active_cmdi": _Entry((78,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "active_crlf": _Entry((113, 93), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    "active_ssti": _Entry((1336, 94), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "active_graphql": _Entry((200,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "active_graphql/graphql_sqli": _Entry((89,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "active_redirect": _Entry((601,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    "active_cors": _Entry((942, 346), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", 6.5),
    # a subdomain must first be taken over or hold a script flaw: higher attack complexity
    "active_cors/cors_subdomain_origin_reflected": _Entry(
        (942, 346), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.3
    ),
    "active_ssrf": _Entry((918,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N", 7.2),
    "active_idor": _Entry((639, 284), "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
    "active_auth": _Entry((384, 204), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", 8.1),
    "active_forms": _Entry((79, 89), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "active_forms/reflected_xss_post": _Entry((79,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    "active_forms/sql_error_post": _Entry((89,), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
}

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
_GHSA = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b")


class Classification(BaseModel):
    cwe: list[str]  # "CWE-79"
    cvss_vector: str | None  # indicative CVSS v3.1 base vector (the typical case)
    cvss_score: float | None
    cves: list[str]  # CVE ids the scanner reported (dependency advisories), else empty
    advisories: list[str]  # other advisory ids (GHSA)


def classify(check_id: str, finding_key: str, params: dict[str, str] | None = None) -> Classification:
    entry = _BY_CHECK.get(f"{check_id}/{finding_key}") or _BY_CHECK.get(check_id)
    text = " ".join((params or {}).values())
    cves = sorted(set(_CVE.findall(text)))
    ghsa = sorted(set(_GHSA.findall(text)))
    if entry is None:
        return Classification(cwe=[], cvss_vector=None, cvss_score=None, cves=cves, advisories=ghsa)
    return Classification(
        cwe=[f"CWE-{n}" for n in entry.cwe],
        cvss_vector=entry.cvss,
        cvss_score=entry.score,
        cves=cves,
        advisories=ghsa,
    )


def known_checks() -> set[str]:
    return {k.split("/", 1)[0] for k in _BY_CHECK}
