from datetime import UTC, datetime, timedelta

from xrpl_did_vc_poc.crypto import generate_private_key, private_key_to_jwk
from xrpl_did_vc_poc.did import did_from_account
from xrpl_did_vc_poc.holder import HolderService
from xrpl_did_vc_poc.issuer import IssuerService
from xrpl_did_vc_poc.vp import verify_vp_signature


def test_vp_local_signature():
    issuer_key = generate_private_key()
    holder_key = generate_private_key()
    issuer_did = did_from_account("rIssuer")
    holder_did = did_from_account("rHolder")
    vc = IssuerService(issuer_did, "rIssuer", issuer_key).issue_kyc_vc(
        holder_did,
        "rHolder",
        {"kycLevel": "BASIC", "amlScreened": True, "jurisdiction": "KR"},
        datetime.now(tz=UTC) - timedelta(minutes=1),
        datetime.now(tz=UTC) + timedelta(days=1),
    )
    vp = HolderService(holder_did, holder_key).create_vp(vc, "challenge-1", "example.com")
    assert vp["proof"]["challenge"] == "challenge-1"
    assert vp["proof"]["domain"] == "example.com"
    assert verify_vp_signature(vp, private_key_to_jwk(holder_key))
    vp["proof"]["challenge"] = "challenge-2"
    assert not verify_vp_signature(vp, private_key_to_jwk(holder_key))
