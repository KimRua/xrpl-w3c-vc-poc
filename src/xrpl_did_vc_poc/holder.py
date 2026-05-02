from typing import Any

from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey

from .vp import create_vp


class HolderService:
    def __init__(self, holder_did: str, private_key: EllipticCurvePrivateKey, key_id: str = "holder-key-1"):
        self.holder_did = holder_did
        self.private_key = private_key
        self.key_id = key_id

    @property
    def verification_method(self) -> str:
        return f"{self.holder_did}#{self.key_id}"

    def create_vp(self, vc: dict[str, Any], challenge: str, domain: str) -> dict[str, Any]:
        return create_vp(
            self.holder_did,
            vc,
            challenge,
            domain,
            self.private_key,
            self.verification_method,
        )
