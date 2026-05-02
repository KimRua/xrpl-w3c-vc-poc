from typing import Any

import requests
from xrpl.clients import JsonRpcClient

from .canonical import canonical_json, multihash_sha2_256
from .did import account_from_did
from .hexutil import bytes_to_hex, hex_to_utf8
from .xrpl_ledger import get_did_entry


class XrplDidResolver:
    def __init__(self, client: JsonRpcClient):
        self.client = client

    def resolve(self, did: str) -> dict[str, Any]:
        account = account_from_did(did)
        entry = get_did_entry(self.client, account)
        if not entry:
            raise ValueError(f"DID ledger entry not found for {did}")

        uri_hex = str(entry.get("URI") or entry.get("uri") or "")
        data_hex = str(entry.get("Data") or entry.get("data") or "").upper()
        if not uri_hex or not data_hex:
            raise ValueError(f"DID ledger entry missing URI/Data for {did}")

        uri = hex_to_utf8(uri_hex)
        response = requests.get(uri, timeout=30)
        response.raise_for_status()
        did_document = response.json()

        computed_hash = bytes_to_hex(multihash_sha2_256(canonical_json(did_document)))
        if computed_hash != data_hex:
            raise ValueError(f"DID Document hash mismatch for {did}: ledger={data_hex} fetched={computed_hash}")

        if did_document.get("id") != did:
            raise ValueError(f"DID Document id mismatch for {did}")
        for method in did_document.get("verificationMethod", []):
            if method.get("controller") != did:
                raise ValueError(f"verificationMethod controller mismatch for {method.get('id')}")

        return {
            "didResolutionMetadata": {
                "contentType": "application/did+json",
                "ledger": "xrpl",
                "account": account,
            },
            "didDocument": did_document,
            "didDocumentMetadata": {
                "uri": uri,
                "dataHash": data_hex,
            },
        }


def find_verification_method(did_document: dict[str, Any], verification_method_id: str) -> dict[str, Any] | None:
    for method in did_document.get("verificationMethod", []):
        if method.get("id") == verification_method_id:
            return method
    return None
