# Issuer & Verifier Python Package Prompt

```text
너는 Python backend 개발자다. 목표는 현재 XRPL DID / W3C VC PoC 소스를 기반으로 issuer와 verifier backend에서 재사용 가능한 Python package로 정리하는 것이다.

현재 소스:
- core/xrpl_did_vc_poc
- Python 3.12+
- xrpl-py >= 4.5.0
- 실제 Devnet/Testnet에서 DIDSet, CredentialCreate, CredentialAccept, CredentialDelete 동작 확인 완료

중요:
- 기존 PoC의 동작 호환성을 깨지 마라.
- 최소 변경으로 package boundary를 정리해라.
- holder Android 앱과 상호운용되어야 한다.
- XRPL transaction schema는 바꾸지 마라.
- 민감 claim은 VC 내부에 계속 포함한다.
- credentialSalt는 VC top-level에 유지하고 vc_core hash/signing 대상에 포함한다.

목표 패키지 구조:
src/xrpl_did_vc/
  __init__.py
  canonical.py
  crypto.py
  did.py
  diddoc.py
  resolver.py
  vc.py
  vp.py
  xrpl/
    __init__.py
    client.py
    ledger.py
    config.py
  issuer/
    __init__.py
    service.py
    api_models.py
  verifier/
    __init__.py
    service.py
    policy.py
    api_models.py
  storage/
    __init__.py
    interfaces.py
  errors.py

현재 PoC demo/test 전용 코드는 분리:
examples/
  demo_issuer_verifier_flow.py
tests/
  unit/
  integration/

핵심 재사용 대상:
- canonical_json
- multihash_sha2_256
- secp256k1 JWK encode/decode
- VC signing and verification
- VP signing and verification
- DID resolver
- XRPL DIDSet
- XRPL CredentialCreate
- XRPL CredentialAccept lookup support
- XRPL CredentialDelete
- Ripple epoch helpers

Issuer backend 책임:
1. issuer XRPL account 관리
2. issuer DID signing key 관리
3. issuer DID Document 생성/갱신
4. DIDSet 제출
5. VC 발급
6. VC credentialStatus 생성
7. CredentialCreate 제출
8. key rotation
9. compromise/revocation 시 CredentialDelete 제출

Verifier backend 책임:
1. issuer DID resolve
2. holder DID resolve
3. VC proof 검증
4. VP proof 검증
5. credentialStatus credentialType 재계산
6. XRPL Credential ledger_entry 조회
7. lsfAccepted 확인
8. Expiration 확인
9. verifier business policy 분리

VerificationResult:
{
  "ok": bool,
  "errors": list[str],
  "details": dict
}

Business policy는 cryptographic/status verification과 분리:
- issuer allowlist
- accepted kycLevel
- accepted jurisdiction
- minimum assurance level
- expiration grace policy

VC core/hash 규칙:
- vc_core = VC without "credentialStatus" and without "proof"
- credentialSalt는 top-level field이며 vc_core에 반드시 포함된다.
- vc_core_hash = sha256(canonical_json(vc_core))
- credential_type_bytes = b"VC_STATUS_V1:" + vc_core_hash
- credential_type_hex = uppercase hex
- length <= 64 bytes

Proof 규칙:
- 기존 PoC proof model 유지
- production JOSE/COSE 아님
- signing input:
  b"POC-DATA-INTEGRITY-v1"
  + canonical_json(document_without_proof)
  + b"."
  + canonical_json(proof_options_without_value)
- VC proofPurpose = assertionMethod
- VP proofPurpose = authentication
- proofValue = base64url DER ECDSA signature without padding

DID/XRPL 규칙:
- DID format:
  did:xrpl:1:{xrplAccountAddress}
- DID.URI = hex(utf8(didDocumentUrl))
- DID.Data = hex(multihash_sha2_256(canonical_json(didDocument)))
- DID Document itself is hosted off-chain.

XRPL network policy:
- default must not be Mainnet
- default Devnet or environment selected Testnet
- XRPL_JSON_RPC_URL configurable
- Mainnet URL configured이면 ALLOW_MAINNET=1과 explicit runtime flag 없이는 abort
- temDISABLED handling 유지

Backend integration 방향:
- FastAPI/Flask 같은 web framework는 package core에 넣지 마라.
- framework adapter는 examples 또는 별도 app layer에 둔다.
- package는 pure service/library 형태로 유지한다.
- storage는 interface만 둔다.

테스트 요구사항:
- canonical_json stable
- multihash_sha2_256
- credentialType length
- same issuer/holder/claims/validFrom/validUntil이어도 credentialSalt 때문에 credentialType/vcCoreHash가 다름
- VC local signature success
- salt tamper -> signature failure and credentialType mismatch
- VP local signature success
- wrong challenge/domain failure
- verifier policy와 cryptographic verification 분리 테스트
- RUN_XRPL_INTEGRATION=1 기반 Devnet/Testnet integration tests

Deliverables:
1. Clean Python package
2. Backward-compatible example demo
3. README for backend developers
4. Migration notes from PoC package
5. Testnet/Devnet integration test guide
6. Android interoperability notes

Do not:
- remove sensitive claims from VC
- externalize claims
- change XRPL transaction schema
- switch proof format yet
- introduce production JSON-LD RDF normalization in this step
- make Mainnet default
```
