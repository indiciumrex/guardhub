"""Offline tests of the testssl id -> GuardHub key mapping (python3 -m pytest test_compare.py)."""

from compare import tls_keys


def rec(i, sev, fin):
    return {"id": i, "severity": sev, "finding": fin}


def test_clean_server_maps_to_nothing():
    r = [rec("SSLv3", "OK", "not offered"), rec("TLS1", "INFO", "not offered"), rec("TLS1_3", "OK", "offered"),
         rec("cipherlist_LOW", "OK", "not offered"), rec("cipherlist_3DES_IDEA", "INFO", "not offered"),
         rec("FS", "OK", "offered"), rec("cert_chain_of_trust", "OK", "passed."), rec("cert_trust", "OK", "Ok via SAN"),
         rec("cert_expirationStatus", "OK", ">= 60 days"), rec("cert_keySize", "INFO", "RSA 2048 bits"),
         rec("cert_signatureAlgorithm", "OK", "SHA256 with RSA"), rec("cert_extlifeSpan", "OK", "certificate has no extended life time according to browser forum"),
         rec("certificate_transparency", "OK", "yes (certificate extension)"), rec("OCSP_stapling", "OK", "offered"),
         rec("RC4", "OK", "not vulnerable")]
    assert tls_keys(r) == set()


def test_each_problem_maps_to_its_key():
    cases = {
        "legacy_tls_supported": [rec("TLS1", "LOW", "offered (deprecated)")],
        "tls13_unsupported": [rec("TLS1_3", "LOW", "not offered")],
        "weak_cipher_insecure": [rec("RC4", "HIGH", "VULNERABLE, Detected ciphers: RC4-SHA")],
        "weak_cipher_3des": [rec("cipherlist_3DES_IDEA", "MEDIUM", "offered")],
        "no_forward_secrecy": [rec("FS", "MEDIUM", "No ciphers supporting Forward Secrecy offered")],
        "cert_hostname_mismatch": [rec("cert_trust", "HIGH", "certificate does not match supplied URI")],
        "cert_expired": [rec("cert_expirationStatus", "CRITICAL", "expired")],
        "cert_weak_key": [rec("cert_keySize <hostCert#1>", "MEDIUM", "RSA 1024 bits")],
        "cert_weak_signature": [rec("cert_signatureAlgorithm", "MEDIUM", "SHA1 with RSA")],
        "cert_lifetime_too_long": [rec("cert_extlifeSpan", "MEDIUM", "800 >= 398 days")],
        "cert_no_sct": [rec("certificate_transparency", "INFO", "--")],
        "ocsp_stapling_missing": [rec("OCSP_stapling", "LOW", "not offered")],
        "sslv3_supported": [rec("SSLv3", "HIGH", "offered")],
        "tls_compression_enabled": [rec("CRIME_TLS", "HIGH", "VULNERABLE")],
        "weak_dh_params": [rec("DH_groups", "MEDIUM", "Unknown DH group (1024 bits)")],
    }
    for key, recs in cases.items():
        assert key in tls_keys(recs), key


def test_chain():
    assert tls_keys([rec("cert_chain_of_trust", "CRITICAL", "failed (self signed).")]) == {"cert_untrusted"}
    assert tls_keys([rec("cert_chain_of_trust", "CRITICAL", "failed (chain incomplete).")]) == {"cert_untrusted", "chain_incomplete"}


def test_expiry_is_one_finding_not_also_untrusted():
    r = [rec("cert_chain_of_trust", "CRITICAL", "failed (expired)."), rec("cert_expirationStatus", "CRITICAL", "expired")]
    assert tls_keys(r) == {"cert_expired"}


def test_ocsp_info_without_responder_is_not_missing_stapling():
    assert tls_keys([rec("OCSP_stapling", "INFO", "not offered")]) == set()


def test_sslv3_is_not_also_legacy():
    assert tls_keys([rec("SSLv3", "HIGH", "offered")]) == {"sslv3_supported"}


def test_dh_and_crime_negatives():
    r = [rec("DH_groups", "OK", "Unknown DH group (2048 bits)"), rec("DH_groups", "INFO", "Unknown DH group (1536 bits)"),
         rec("CRIME_TLS", "OK", "not vulnerable"), rec("CRIME_TLS", "WARN", "Check failed, couldn't connect")]
    assert tls_keys(r) == set()
