from datetime import UTC, datetime, timedelta

import pytest

from xrpl_did_vc_poc.crypto import generate_private_key, private_key_to_jwk
from xrpl_did_vc_poc.did import issuer_diddoc_multi
from xrpl_did_vc_poc.issuer import IssuerService
from xrpl_did_vc_poc.vc import credential_type_hex_for_vc
from xrpl_did_vc_poc.xrpl_ledger import submit_credential_accept, submit_credential_delete, submit_did_set

from conftest import issue_and_accept, verifier_for


@pytest.mark.integration
def test_integration_revocation(integration_env):
    vc1 = issue_and_accept(integration_env)
    issuer_key_2 = generate_private_key()
    issuer_doc_v2 = issuer_diddoc_multi(
        integration_env["issuer_did"],
        [
            ("issuer-key-1", private_key_to_jwk(integration_env["issuer_key_1"])),
            ("issuer-key-2", private_key_to_jwk(issuer_key_2)),
        ],
        ["issuer-key-1", "issuer-key-2"],
    )
    integration_env["server"].write_json("issuer/diddoc.json", issuer_doc_v2)
    submit_did_set(integration_env["client"], integration_env["issuer_wallet"], integration_env["issuer_url"], issuer_doc_v2)
    issuer_2 = IssuerService(integration_env["issuer_did"], integration_env["issuer_wallet"].address, issuer_key_2, "issuer-key-2")
    vc2 = issuer_2.issue_kyc_vc(
        integration_env["holder_did"],
        integration_env["holder_wallet"].address,
        {"kycLevel": "BASIC", "amlScreened": True, "jurisdiction": "KR"},
        datetime.now(tz=UTC) - timedelta(minutes=1),
        datetime.now(tz=UTC) + timedelta(days=30),
    )
    issuer_2.submit_status(integration_env["client"], integration_env["issuer_wallet"], vc2, integration_env["holder_wallet"].address)
    submit_credential_accept(
        integration_env["client"],
        integration_env["holder_wallet"],
        integration_env["issuer_wallet"].address,
        vc2["credentialStatus"]["credentialType"],
    )
    issuer_doc_v3 = issuer_diddoc_multi(
        integration_env["issuer_did"],
        [
            ("issuer-key-1", private_key_to_jwk(integration_env["issuer_key_1"])),
            ("issuer-key-2", private_key_to_jwk(issuer_key_2)),
        ],
        ["issuer-key-2"],
    )
    integration_env["server"].write_json("issuer/diddoc.json", issuer_doc_v3)
    submit_did_set(integration_env["client"], integration_env["issuer_wallet"], integration_env["issuer_url"], issuer_doc_v3)
    submit_credential_delete(
        integration_env["client"],
        integration_env["issuer_wallet"],
        integration_env["holder_wallet"].address,
        credential_type_hex_for_vc(vc1),
    )
    verifier = verifier_for(integration_env)
    assert not verifier.verify_vc(vc1).ok
    assert verifier.verify_vc(vc2).ok
