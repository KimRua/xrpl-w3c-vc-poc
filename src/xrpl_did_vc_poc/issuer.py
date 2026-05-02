from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from xrpl.clients import JsonRpcClient
from xrpl.wallet import Wallet

from .vc import add_vc_proof, build_kyc_vc, make_credential_status
from .xrpl_ledger import submit_credential_create


class IssuerService:
    def __init__(
        self,
        issuer_did: str,
        issuer_account: str,
        private_key: EllipticCurvePrivateKey,
        key_id: str = "issuer-key-1",
    ):
        self.issuer_did = issuer_did
        self.issuer_account = issuer_account
        self.private_key = private_key
        self.key_id = key_id

    @property
    def verification_method(self) -> str:
        return f"{self.issuer_did}#{self.key_id}"

    def issue_kyc_vc(
        self,
        holder_did: str,
        holder_account: str,
        claims: dict[str, Any],
        valid_from: datetime,
        valid_until: datetime,
    ) -> dict[str, Any]:
        vc = build_kyc_vc(self.issuer_did, holder_did, claims, valid_from, valid_until)
        vc["credentialStatus"] = make_credential_status(vc, self.issuer_account, holder_account)
        return add_vc_proof(vc, self.private_key, self.verification_method)

    def submit_status(
        self,
        client: JsonRpcClient,
        issuer_wallet: Wallet,
        vc: dict[str, Any],
        holder_account: str,
        status_uri: str | None = None,
    ) -> dict:
        return submit_credential_create(
            client,
            issuer_wallet,
            holder_account,
            vc["credentialStatus"]["credentialType"],
            expiration=datetime.fromisoformat(vc["validUntil"].replace("Z", "+00:00")),
            uri=status_uri,
        )
