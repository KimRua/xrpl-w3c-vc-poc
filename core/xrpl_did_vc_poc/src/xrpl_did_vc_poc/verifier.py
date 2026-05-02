from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable

from xrpl.clients import JsonRpcClient

from .did import account_from_did
from .resolver import XrplDidResolver, find_verification_method
from .vc import credential_type_hex_for_vc, parse_datetime, verify_vc_signature
from .vp import verify_vp_signature
from .xrpl_ledger import get_credential_entry, is_credential_active


@dataclass
class VerificationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "errors": self.errors, "details": self.details}


StatusLookup = Callable[[str, str, str], dict[str, Any] | None]


class VerifierService:
    def __init__(
        self,
        resolver: XrplDidResolver,
        client: JsonRpcClient | None = None,
        status_lookup: StatusLookup | None = None,
    ):
        self.resolver = resolver
        self.client = client or resolver.client
        self.status_lookup = status_lookup

    def _credential_entry(self, issuer: str, subject: str, credential_type: str) -> dict[str, Any] | None:
        if self.status_lookup:
            return self.status_lookup(issuer, subject, credential_type)
        return get_credential_entry(self.client, issuer, subject, credential_type)

    def verify_vc(self, vc: dict[str, Any], now: datetime | None = None) -> VerificationResult:
        now = (now or datetime.now(tz=UTC)).astimezone(UTC)
        errors: list[str] = []
        details: dict[str, Any] = {}

        try:
            issuer_did = str(vc["issuer"])
            issuer_account = account_from_did(issuer_did)
            resolution = self.resolver.resolve(issuer_did)
            diddoc = resolution["didDocument"]
            proof = vc.get("proof") or {}
            vm_id = str(proof.get("verificationMethod", ""))
            method = find_verification_method(diddoc, vm_id)
            if proof.get("proofPurpose") != "assertionMethod":
                errors.append("VC proofPurpose is not assertionMethod")
            if method is None:
                errors.append("VC verificationMethod not found in issuer DID Document")
            elif vm_id not in diddoc.get("assertionMethod", []):
                errors.append("VC verificationMethod is not authorized for assertionMethod")
            elif not verify_vc_signature(vc, method["publicKeyJwk"]):
                errors.append("VC signature verification failed")

            valid_from = parse_datetime(str(vc["validFrom"]))
            valid_until = parse_datetime(str(vc["validUntil"]))
            if not (valid_from <= now <= valid_until):
                errors.append("VC is outside validFrom/validUntil")

            status = vc.get("credentialStatus") or {}
            expected_type = credential_type_hex_for_vc(vc)
            if status.get("credentialType") != expected_type:
                errors.append("VC credentialStatus credentialType mismatch")

            subject_did = str(vc["credentialSubject"]["id"])
            subject_account = account_from_did(subject_did)
            if status.get("issuer") != issuer_account:
                errors.append("VC credentialStatus issuer does not match issuer DID account")
            if status.get("subject") != subject_account:
                errors.append("VC credentialStatus subject does not match credentialSubject DID account")

            entry = self._credential_entry(issuer_account, subject_account, expected_type)
            details["credentialEntryFound"] = entry is not None
            details["credentialAccepted"] = is_credential_active(entry, now)
            if not is_credential_active(entry, now):
                errors.append("XRPL Credential status is not active")
        except Exception as exc:
            errors.append(str(exc))

        return VerificationResult(ok=not errors, errors=errors, details=details)

    def verify_vp(
        self,
        vp: dict[str, Any],
        expected_challenge: str,
        expected_domain: str,
        now: datetime | None = None,
    ) -> VerificationResult:
        errors: list[str] = []
        details: dict[str, Any] = {}
        try:
            holder_did = str(vp["holder"])
            resolution = self.resolver.resolve(holder_did)
            diddoc = resolution["didDocument"]
            proof = vp.get("proof") or {}
            vm_id = str(proof.get("verificationMethod", ""))
            method = find_verification_method(diddoc, vm_id)
            if proof.get("proofPurpose") != "authentication":
                errors.append("VP proofPurpose is not authentication")
            if proof.get("challenge") != expected_challenge:
                errors.append("VP challenge mismatch")
            if proof.get("domain") != expected_domain:
                errors.append("VP domain mismatch")
            if method is None:
                errors.append("VP verificationMethod not found in holder DID Document")
            elif vm_id not in diddoc.get("authentication", []):
                errors.append("VP verificationMethod is not authorized for authentication")
            elif not verify_vp_signature(vp, method["publicKeyJwk"]):
                errors.append("VP signature verification failed")

            for index, vc in enumerate(vp.get("verifiableCredential", [])):
                vc_result = self.verify_vc(vc, now)
                details[f"vc_{index}"] = vc_result.to_dict()
                if not vc_result.ok:
                    errors.append(f"embedded VC {index} failed verification")
                if vc.get("credentialSubject", {}).get("id") != holder_did:
                    errors.append(f"embedded VC {index} subject does not match VP holder")
        except Exception as exc:
            errors.append(str(exc))

        return VerificationResult(ok=not errors, errors=errors, details=details)
