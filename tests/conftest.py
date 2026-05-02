import os
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import pytest

from xrpl_did_vc_poc.config import load_config
from xrpl_did_vc_poc.crypto import generate_private_key, private_key_to_jwk
from xrpl_did_vc_poc.did import did_from_account, holder_diddoc, issuer_diddoc_multi
from xrpl_did_vc_poc.diddoc_server import DidDocServer
from xrpl_did_vc_poc.issuer import IssuerService
from xrpl_did_vc_poc.resolver import XrplDidResolver
from xrpl_did_vc_poc.verifier import VerifierService
from xrpl_did_vc_poc.xrpl_client import enforce_mainnet_policy, load_or_create_wallets, make_client
from xrpl_did_vc_poc.xrpl_ledger import submit_credential_accept, submit_did_set

INTEGRATION_SKIP_REASON = "XRPL integration tests require RUN_XRPL_INTEGRATION=1 and funded Devnet/Testnet accounts."


def pytest_runtest_setup(item):
    if "integration" in item.keywords and os.getenv("RUN_XRPL_INTEGRATION") != "1":
        pytest.skip(INTEGRATION_SKIP_REASON)


@pytest.fixture(scope="session")
def xrpl_context():
    config = load_config()
    enforce_mainnet_policy(config.json_rpc_url, config.allow_mainnet_env, allow_mainnet_flag=False)
    client = make_client(config.json_rpc_url)
    issuer_wallet, holder_wallet = load_or_create_wallets(client, config, use_existing_seeds=True)
    return client, issuer_wallet, holder_wallet


@pytest.fixture
def integration_env(xrpl_context):
    client, issuer_wallet, holder_wallet = xrpl_context
    server = DidDocServer(port=0).start()
    issuer_did = did_from_account(issuer_wallet.address)
    holder_did = did_from_account(holder_wallet.address)
    issuer_url = f"{server.base_url}/issuer/diddoc.json"
    holder_url = f"{server.base_url}/holder/{quote(holder_did, safe='')}/diddoc.json"
    issuer_key_1 = generate_private_key()
    holder_key_1 = generate_private_key()
    issuer_doc = issuer_diddoc_multi(issuer_did, [("issuer-key-1", private_key_to_jwk(issuer_key_1))], ["issuer-key-1"])
    holder_doc = holder_diddoc(holder_did, "holder-key-1", private_key_to_jwk(holder_key_1))
    server.write_json("issuer/diddoc.json", issuer_doc)
    server.write_json(f"holder/{holder_did}/diddoc.json", holder_doc)
    submit_did_set(client, issuer_wallet, issuer_url, issuer_doc)
    submit_did_set(client, holder_wallet, holder_url, holder_doc)
    try:
        yield {
            "client": client,
            "issuer_wallet": issuer_wallet,
            "holder_wallet": holder_wallet,
            "server": server,
            "issuer_did": issuer_did,
            "holder_did": holder_did,
            "issuer_url": issuer_url,
            "holder_url": holder_url,
            "issuer_key_1": issuer_key_1,
            "holder_key_1": holder_key_1,
            "issuer_doc": issuer_doc,
            "holder_doc": holder_doc,
            "resolver": XrplDidResolver(client),
        }
    finally:
        server.stop()


def issue_and_accept(env):
    valid_from = datetime.now(tz=UTC) - timedelta(minutes=1)
    valid_until = datetime.now(tz=UTC) + timedelta(days=30)
    issuer = IssuerService(
        env["issuer_did"],
        env["issuer_wallet"].address,
        env["issuer_key_1"],
        "issuer-key-1",
    )
    vc = issuer.issue_kyc_vc(
        env["holder_did"],
        env["holder_wallet"].address,
        {"kycLevel": "BASIC", "amlScreened": True, "jurisdiction": "KR"},
        valid_from,
        valid_until,
    )
    issuer.submit_status(env["client"], env["issuer_wallet"], vc, env["holder_wallet"].address)
    submit_credential_accept(
        env["client"],
        env["holder_wallet"],
        env["issuer_wallet"].address,
        vc["credentialStatus"]["credentialType"],
    )
    return vc


def verifier_for(env):
    return VerifierService(env["resolver"], env["client"])
