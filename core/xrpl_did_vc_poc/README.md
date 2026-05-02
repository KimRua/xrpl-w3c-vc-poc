# XRPL DID / W3C VC PoC

This is a Python 3.12+ proof of concept for XRPL-native DID, W3C-style Verifiable Credentials, and Verifiable Presentations.

It uses actual `xrpl-py` transactions against XRPL Devnet/Testnet:

- `DIDSet` for issuer and holder DID entries
- `CredentialCreate` for per-VC status creation
- `CredentialAccept` by the holder
- `CredentialDelete` for revocation

It does not use XRPL Mainnet by default. Testnet and Devnet funds have no real-world value, and Devnet/Testnet ledger state may reset.

## Install

```bash
cd core/xrpl_did_vc_poc
pip install -e ".[dev]"
```

## Run The Demo

```bash
python -m xrpl_did_vc_poc.demo --network devnet
```

Devnet is the default because this PoC depends on DID and Credentials-related transaction types.

Supported JSON-RPC URLs:

- Devnet: `https://s.devnet.rippletest.net:51234`
- Testnet: `https://s.altnet.rippletest.net:51234`

Override the endpoint with:

```bash
XRPL_JSON_RPC_URL=https://s.devnet.rippletest.net:51234 python -m xrpl_did_vc_poc.demo
```

Mainnet is blocked unless both are true:

- `ALLOW_MAINNET=1`
- CLI flag `--allow-mainnet`

Even then, the demo prints a strong warning.

## Environment

See `.env.example`.

Important variables:

- `XRPL_JSON_RPC_URL`
- `XRPL_NETWORK_NAME`
- `XRPL_ISSUER_SEED`
- `XRPL_HOLDER_SEED`
- `DID_DOC_BASE_URL`
- `ALLOW_MAINNET`
- `XRPL_FAUCET_HOST`
- `RUN_XRPL_INTEGRATION`

If `XRPL_ISSUER_SEED` and `XRPL_HOLDER_SEED` are not provided, the PoC funds wallets with `generate_faucet_wallet`. Generated test/devnet seeds are saved only to `.poc-seeds.json`, which is ignored by git. Never commit `.env` or `.poc-seeds.json`.

## DID Document Hosting

`DID.URI` stores an off-chain DID Document URL. `DID.Data` stores:

```text
hex(multihash_sha2_256(canonical_json(did_document)))
```

For production, DID.URI should point to a stable HTTPS URL. This PoC uses local HTTP only for reproducibility.

The demo serves DID Documents with Python `http.server.ThreadingHTTPServer`, defaulting to:

```text
http://127.0.0.1:8765
```

## VC Status Model

VC status is managed per VC with an XRPL Credential entry.

```text
CredentialType = hex(b"VC_STATUS_V1:" + sha256(canonical_json(vc_core)))
```

`vc_core` is the VC without `credentialStatus` and without `proof`, which avoids circular hashing.
Each issued VC also includes a top-level `credentialSalt` generated with CSPRNG randomness. The salt stays inside the signed VC core and makes per-VC `vcCoreHash` and `CredentialType` values distinct, reducing offline guessing risk for low-entropy claim sets without removing sensitive claims from the VC.

Rules:

- `CredentialCreate` is submitted by the issuer.
- `CredentialAccept` is submitted by the holder.
- A Credential is active only if the ledger entry exists, has `lsfAccepted`, and is not expired.
- `CredentialDelete` removes the Credential entry and is used as revocation.

## Key Rotation And Compromise

Normal issuer key rotation keeps old public keys in the DID Document so previously issued VCs remain verifiable. The issuer submits a new `DIDSet` with the same URI and a new `Data` hash.

For key compromise, the compromised key is removed from `assertionMethod` or removed from the DID Document, and affected VC status entries are revoked with `CredentialDelete`.

## PoC Limitations

This PoC intentionally separates:

- DIDDoc/public key discovery
- VC/VP signature verification
- VC status verification
- verifier business policy

It does not implement production JSON-LD canonicalization. The deterministic JSON function is only:

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

It does not implement production JOSE/COSE. The proof format is a PoC-only Data Integrity-like ECDSA secp256k1 signature.

For production:

- use stable HTTPS DIDDoc hosting,
- use a real DID method profile for `did:xrpl` network identifiers,
- harden key management,
- implement a proper VC proof format,
- implement an issuer trust registry or allowlist,
- implement privacy controls.

For Devnet/Testnet simplicity, DID strings use:

```text
did:xrpl:1:{xrplAccountAddress}
```

The final DID method profile must define network identifiers precisely.

## Tests

Unit tests:

```bash
pytest
```

Integration tests submit real XRPL transactions and are gated:

```bash
RUN_XRPL_INTEGRATION=1 pytest -m integration -s
```

If `RUN_XRPL_INTEGRATION=1` is not set, integration tests skip with:

```text
XRPL integration tests require RUN_XRPL_INTEGRATION=1 and funded Devnet/Testnet accounts.
```
