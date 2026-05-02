import pytest

from xrpl_did_vc_poc.holder import HolderService

from conftest import issue_and_accept, verifier_for


@pytest.mark.integration
def test_integration_vp_verify_success(integration_env):
    vc = issue_and_accept(integration_env)
    vp = HolderService(integration_env["holder_did"], integration_env["holder_key_1"]).create_vp(
        vc,
        "challenge-1",
        "example.com",
    )
    assert verifier_for(integration_env).verify_vp(vp, "challenge-1", "example.com").ok


@pytest.mark.integration
def test_integration_vp_replay_wrong_challenge_fails(integration_env):
    vc = issue_and_accept(integration_env)
    vp = HolderService(integration_env["holder_did"], integration_env["holder_key_1"]).create_vp(
        vc,
        "challenge-1",
        "example.com",
    )
    assert not verifier_for(integration_env).verify_vp(vp, "wrong-challenge", "example.com").ok
