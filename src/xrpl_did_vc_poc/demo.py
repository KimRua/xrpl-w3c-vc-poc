import argparse
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

from .config import DEFAULT_DEVNET_URL, TESTNET_URL, load_config
from .crypto import generate_private_key, private_key_to_jwk
from .did import did_from_account, holder_diddoc, holder_diddoc_url, issuer_diddoc_multi, issuer_diddoc_url
from .diddoc_server import DidDocServer
from .holder import HolderService
from .issuer import IssuerService
from .resolver import XrplDidResolver
from .verifier import VerifierService
from .vc import credential_type_hex_for_vc
from .xrpl_client import enforce_mainnet_policy, load_or_create_wallets, make_client, tx_hash
from .xrpl_ledger import (
    submit_credential_accept,
    submit_credential_delete,
    submit_did_set,
)


def _server_from_base_url(base_url: str) -> DidDocServer:
    parsed = urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8765
    return DidDocServer(host=host, port=port)


def _print_result(label: str, ok: bool, errors: list[str] | None = None) -> None:
    status = "PASS" if ok else "FAIL"
    print(f"{label}: {status}")
    if errors and not ok:
        for error in errors:
            print(f"  - {error}")


def run(args: argparse.Namespace) -> int:
    network_url = TESTNET_URL if args.network == "testnet" else DEFAULT_DEVNET_URL
    config = load_config(
        json_rpc_url=args.json_rpc_url or network_url,
        network_name=args.network,
    )
    enforce_mainnet_policy(config.json_rpc_url, config.allow_mainnet_env, args.allow_mainnet)
    client = make_client(config.json_rpc_url)

    server = _server_from_base_url(config.did_doc_base_url)
    server.start()
    print(f"DID Document server: {server.base_url}")
    print("For production, DID.URI should point to a stable HTTPS URL. This PoC uses local HTTP only for reproducibility.")

    try:
        issuer_wallet, holder_wallet = load_or_create_wallets(
            client,
            config,
            use_existing_seeds=args.use_existing_seeds,
            reset_seeds=args.reset_seeds,
        )

        issuer_did = did_from_account(issuer_wallet.address)
        holder_did = did_from_account(holder_wallet.address)
        issuer_url = issuer_diddoc_url(server.base_url)
        holder_url = holder_diddoc_url(server.base_url, holder_did)
        print(f"JSON-RPC URL: {config.json_rpc_url}")
        print(f"Issuer DID: {issuer_did}")
        print(f"Holder DID: {holder_did}")

        issuer_key_1 = generate_private_key()
        holder_key_1 = generate_private_key()
        issuer_doc_v1 = issuer_diddoc_multi(
            issuer_did,
            [("issuer-key-1", private_key_to_jwk(issuer_key_1))],
            ["issuer-key-1"],
        )
        holder_doc = holder_diddoc(holder_did, "holder-key-1", private_key_to_jwk(holder_key_1))
        server.write_json("issuer/diddoc.json", issuer_doc_v1)
        server.write_json(f"holder/{holder_did}/diddoc.json", holder_doc)

        didset_issuer_v1 = submit_did_set(client, issuer_wallet, issuer_url, issuer_doc_v1)
        didset_holder = submit_did_set(client, holder_wallet, holder_url, holder_doc)
        print(f"Issuer DIDSet tx: {tx_hash(didset_issuer_v1)}")
        print(f"Holder DIDSet tx: {tx_hash(didset_holder)}")

        resolver = XrplDidResolver(client)
        verifier = VerifierService(resolver, client)
        resolver.resolve(issuer_did)
        resolver.resolve(holder_did)

        valid_from = datetime.now(tz=UTC) - timedelta(minutes=1)
        valid_until = datetime.now(tz=UTC) + timedelta(days=30)
        claims = {"kycLevel": "BASIC", "amlScreened": True, "jurisdiction": "KR"}

        issuer_service_1 = IssuerService(issuer_did, issuer_wallet.address, issuer_key_1, "issuer-key-1")
        vc1 = issuer_service_1.issue_kyc_vc(holder_did, holder_wallet.address, claims, valid_from, valid_until)
        create_vc1 = issuer_service_1.submit_status(client, issuer_wallet, vc1, holder_wallet.address)
        accept_vc1 = submit_credential_accept(client, holder_wallet, issuer_wallet.address, vc1["credentialStatus"]["credentialType"])
        print(f"CredentialCreate VC1 tx: {tx_hash(create_vc1)}")
        print(f"CredentialAccept VC1 tx: {tx_hash(accept_vc1)}")

        vc1_before = verifier.verify_vc(vc1)
        holder_service = HolderService(holder_did, holder_key_1, "holder-key-1")
        vp1 = holder_service.create_vp(vc1, "demo-challenge", "xrpl-did-vc-poc")
        vp_before = verifier.verify_vp(vp1, "demo-challenge", "xrpl-did-vc-poc")

        issuer_key_2 = generate_private_key()
        issuer_doc_v2 = issuer_diddoc_multi(
            issuer_did,
            [
                ("issuer-key-1", private_key_to_jwk(issuer_key_1)),
                ("issuer-key-2", private_key_to_jwk(issuer_key_2)),
            ],
            ["issuer-key-1", "issuer-key-2"],
        )
        server.write_json("issuer/diddoc.json", issuer_doc_v2)
        didset_rotation = submit_did_set(client, issuer_wallet, issuer_url, issuer_doc_v2)
        print(f"Issuer rotation DIDSet tx: {tx_hash(didset_rotation)}")

        issuer_service_2 = IssuerService(issuer_did, issuer_wallet.address, issuer_key_2, "issuer-key-2")
        vc2 = issuer_service_2.issue_kyc_vc(holder_did, holder_wallet.address, claims, valid_from, valid_until)
        create_vc2 = issuer_service_2.submit_status(client, issuer_wallet, vc2, holder_wallet.address)
        accept_vc2 = submit_credential_accept(client, holder_wallet, issuer_wallet.address, vc2["credentialStatus"]["credentialType"])
        print(f"CredentialCreate VC2 tx: {tx_hash(create_vc2)}")
        print(f"CredentialAccept VC2 tx: {tx_hash(accept_vc2)}")

        vc1_after_rotation = verifier.verify_vc(vc1)
        vc2_after_rotation = verifier.verify_vc(vc2)
        vc1_after_compromise = None
        vc2_after_compromise = None
        delete_vc1 = None

        if not args.skip_compromise:
            issuer_doc_v3 = issuer_diddoc_multi(
                issuer_did,
                [
                    ("issuer-key-1", private_key_to_jwk(issuer_key_1)),
                    ("issuer-key-2", private_key_to_jwk(issuer_key_2)),
                ],
                ["issuer-key-2"],
            )
            server.write_json("issuer/diddoc.json", issuer_doc_v3)
            didset_compromise = submit_did_set(client, issuer_wallet, issuer_url, issuer_doc_v3)
            delete_vc1 = submit_credential_delete(
                client,
                issuer_wallet,
                holder_wallet.address,
                credential_type_hex_for_vc(vc1),
            )
            print(f"Issuer compromise DIDSet tx: {tx_hash(didset_compromise)}")
            print(f"CredentialDelete VC1 tx: {tx_hash(delete_vc1)}")
            vc1_after_compromise = verifier.verify_vc(vc1)
            vc2_after_compromise = verifier.verify_vc(vc2)

        print("\nFinal summary")
        print("| Check | Result |")
        print("| --- | --- |")
        rows = [
            ("VC1 before rotation", vc1_before.ok),
            ("VP before rotation", vp_before.ok),
            ("VC1 after normal rotation", vc1_after_rotation.ok),
            ("VC2 after normal rotation", vc2_after_rotation.ok),
        ]
        if not args.skip_compromise and vc1_after_compromise and vc2_after_compromise:
            rows.extend(
                [
                    ("VC1 after compromise/revocation", vc1_after_compromise.ok),
                    ("VC2 after compromise/revocation", vc2_after_compromise.ok),
                ]
            )
        for label, ok in rows:
            print(f"| {label} | {'PASS' if ok else 'FAIL'} |")

        _print_result("VC1 before rotation", vc1_before.ok, vc1_before.errors)
        _print_result("VP before rotation", vp_before.ok, vp_before.errors)
        _print_result("VC1 after normal rotation", vc1_after_rotation.ok, vc1_after_rotation.errors)
        _print_result("VC2 after normal rotation", vc2_after_rotation.ok, vc2_after_rotation.errors)
        if vc1_after_compromise and vc2_after_compromise:
            _print_result("VC1 after compromise/revocation", vc1_after_compromise.ok, vc1_after_compromise.errors)
            _print_result("VC2 after compromise/revocation", vc2_after_compromise.ok, vc2_after_compromise.errors)

        if args.keep_server_running:
            print("DID Document server is still running. Press Ctrl+C to stop.")
            while True:
                time.sleep(1)
        return 0
    finally:
        if not args.keep_server_running:
            server.stop()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--network", choices=["devnet", "testnet"], default="devnet")
    parser.add_argument("--json-rpc-url")
    parser.add_argument("--use-existing-seeds", action="store_true")
    parser.add_argument("--reset-seeds", action="store_true")
    parser.add_argument("--allow-mainnet", action="store_true")
    parser.add_argument("--keep-server-running", action="store_true")
    parser.add_argument("--skip-compromise", action="store_true")
    return parser


def main() -> int:
    return run(build_parser().parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
