import pytest
from datetime import UTC, datetime

from xrpl_did_vc_poc.xrpl_ledger import get_credential_entry, is_credential_active

from conftest import issue_and_accept, verifier_for


@pytest.mark.integration
def test_integration_xrpl_vc_status(integration_env):
    vc = issue_and_accept(integration_env)
    entry = get_credential_entry(
        integration_env["client"],
        integration_env["issuer_wallet"].address,
        integration_env["holder_wallet"].address,
        vc["credentialStatus"]["credentialType"],
    )
    assert is_credential_active(entry, datetime.now(tz=UTC))
    assert verifier_for(integration_env).verify_vc(vc).ok


@pytest.mark.integration
def test_integration_vc_tamper_claim_fails(integration_env):
    vc = issue_and_accept(integration_env)
    vc["credentialSubject"]["jurisdiction"] = "US"
    result = verifier_for(integration_env).verify_vc(vc)
    assert not result.ok
