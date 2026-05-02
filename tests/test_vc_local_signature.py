from datetime import UTC, datetime, timedelta

from xrpl_did_vc_poc.crypto import generate_private_key, private_key_to_jwk
from xrpl_did_vc_poc.did import did_from_account
from xrpl_did_vc_poc.issuer import IssuerService
from xrpl_did_vc_poc.vc import credential_type_hex_for_vc, verify_vc_signature


def test_vc_local_signature():
    key = generate_private_key()
    issuer_did = did_from_account("rIssuer")
    holder_did = did_from_account("rHolder")
    service = IssuerService(issuer_did, "rIssuer", key)
    vc = service.issue_kyc_vc(
        holder_did,
        "rHolder",
        {"kycLevel": "BASIC", "amlScreened": True, "jurisdiction": "KR"},
        datetime.now(tz=UTC) - timedelta(minutes=1),
        datetime.now(tz=UTC) + timedelta(days=1),
    )
    assert verify_vc_signature(vc, private_key_to_jwk(key))
    vc["credentialSubject"]["kycLevel"] = "ADVANCED"
    assert not verify_vc_signature(vc, private_key_to_jwk(key))


def test_vc_salt_tamper_breaks_signature_and_credential_type_consistency():
    key = generate_private_key()
    issuer_did = did_from_account("rIssuer")
    holder_did = did_from_account("rHolder")
    service = IssuerService(issuer_did, "rIssuer", key)
    vc = service.issue_kyc_vc(
        holder_did,
        "rHolder",
        {"kycLevel": "BASIC", "amlScreened": True, "jurisdiction": "KR"},
        datetime.now(tz=UTC) - timedelta(minutes=1),
        datetime.now(tz=UTC) + timedelta(days=1),
    )
    assert verify_vc_signature(vc, private_key_to_jwk(key))

    original_credential_type = vc["credentialStatus"]["credentialType"]
    vc["credentialSalt"] = "tampered-salt"

    assert not verify_vc_signature(vc, private_key_to_jwk(key))
    assert credential_type_hex_for_vc(vc) != original_credential_type
