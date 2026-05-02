import pytest


@pytest.mark.integration
def test_integration_xrpl_did(integration_env):
    issuer = integration_env["resolver"].resolve(integration_env["issuer_did"])
    holder = integration_env["resolver"].resolve(integration_env["holder_did"])
    assert issuer["didDocument"]["id"] == integration_env["issuer_did"]
    assert holder["didDocument"]["id"] == integration_env["holder_did"]


@pytest.mark.integration
def test_integration_xrpl_did_hash_mismatch_fails(integration_env):
    bad_doc = dict(integration_env["issuer_doc"])
    bad_doc["extra"] = "changed without DIDSet"
    integration_env["server"].write_json("issuer/diddoc.json", bad_doc)
    with pytest.raises(ValueError, match="hash mismatch"):
        integration_env["resolver"].resolve(integration_env["issuer_did"])
