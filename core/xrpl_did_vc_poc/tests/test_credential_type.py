from datetime import UTC, datetime, timedelta
import re
from unittest.mock import patch

from xrpl_did_vc_poc.did import did_from_account
from xrpl_did_vc_poc.issuer import IssuerService
from xrpl_did_vc_poc.crypto import generate_private_key
from xrpl_did_vc_poc.vc import STATUS_PREFIX, build_kyc_vc, credential_type_bytes_for_vc, vc_core_hash


def test_credential_type_length():
    vc = build_kyc_vc(
        did_from_account("rIssuer"),
        did_from_account("rHolder"),
        {"kycLevel": "BASIC", "amlScreened": True, "jurisdiction": "KR"},
        datetime.now(tz=UTC),
        datetime.now(tz=UTC) + timedelta(days=1),
    )
    credential_type = credential_type_bytes_for_vc(vc)
    assert credential_type.startswith(STATUS_PREFIX)
    assert len(credential_type) <= 64


def test_same_vc_inputs_get_distinct_credential_types_and_core_hashes():
    key = generate_private_key()
    issuer_did = did_from_account("rIssuer")
    holder_did = did_from_account("rHolder")
    valid_from = datetime(2026, 1, 1, tzinfo=UTC)
    valid_until = datetime(2026, 2, 1, tzinfo=UTC)
    claims = {"kycLevel": "BASIC", "amlScreened": True, "jurisdiction": "KR"}
    service = IssuerService(issuer_did, "rIssuer", key)

    with patch("xrpl_did_vc_poc.vc.uuid.uuid4", return_value="fixed-vc-id"):
        vc1 = service.issue_kyc_vc(holder_did, "rHolder", claims, valid_from, valid_until)
        vc2 = service.issue_kyc_vc(holder_did, "rHolder", claims, valid_from, valid_until)

    assert vc1["credentialSalt"] != vc2["credentialSalt"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", vc1["credentialSalt"])
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", vc2["credentialSalt"])
    assert vc1["credentialStatus"]["credentialType"] != vc2["credentialStatus"]["credentialType"]
    assert vc1["credentialStatus"]["vcCoreHash"] != vc2["credentialStatus"]["vcCoreHash"]
    assert vc_core_hash(vc1) != vc_core_hash(vc2)
