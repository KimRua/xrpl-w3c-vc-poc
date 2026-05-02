# Android Wallet Development Prompt

```text
너는 Android/Kotlin 개발자다. 목표는 XRPL DID / W3C VC PoC의 Holder 역할을 Android wallet 앱으로 이식하는 것이다.

참고 소스:
- Python PoC package: core/xrpl_did_vc_poc
- 특히 참고할 모듈:
  - did.py
  - crypto.py
  - canonical.py
  - vc.py
  - vp.py
  - resolver.py
  - xrpl_ledger.py
  - holder.py

앱 역할:
- Holder Android wallet
- Issuer가 발급한 VC를 수신/저장
- XRPL CredentialAccept 트랜잭션 제출
- VC 상태 검증을 위해 XRPL Credential ledger entry 조회
- VP 생성 및 holder proof 서명
- verifier에게 VP 전달

중요한 호환성 요구사항:
1. Python PoC와 동일한 DID 형식을 사용한다.
   - did:xrpl:1:{xrplAccountAddress}
   - network id "1"은 PoC simplification이다.

2. Python PoC와 동일한 canonical JSON을 구현한다.
   - sort keys ascending
   - separators(",", ":")
   - UTF-8
   - ensure_ascii=false에 해당하는 동작
   - 이 canonicalization은 production JSON-LD RDF normalization이 아니라 PoC deterministic JSON이다.

3. VC/VP proof signing input은 Python PoC와 byte-for-byte 호환되어야 한다.
   signing_input =
   b"POC-DATA-INTEGRITY-v1"
   + canonical_json(document_without_proof)
   + b"."
   + canonical_json(proof_options_without_value)

4. Holder VP proof 형식:
   {
     "type": "DataIntegrityProof",
     "cryptosuite": "ecdsa-secp256k1-jcs-poc-2026",
     "created": "...ISO8601 Z...",
     "verificationMethod": "{holder_did}#holder-key-1",
     "proofPurpose": "authentication",
     "challenge": "{challenge}",
     "domain": "{domain}",
     "proofValue": "{base64url DER ECDSA signature without padding}"
   }

5. Holder VC/VP signing key는 XRPL account key와 분리한다.
   - XRPL account key: CredentialAccept 등 XRPL transaction signing
   - Holder DID key: VP proof signing
   - PoC 호환을 위해 secp256k1 ECDSA를 사용한다.
   - public key는 DID Document에 JWK로 표현한다:
     {
       "kty": "EC",
       "crv": "secp256k1",
       "x": "...base64url...",
       "y": "...base64url..."
     }

6. VC 안의 민감 claim은 제거하거나 외부화하지 않는다.
   - VC는 issuer가 준 JSON을 그대로 보존한다.
   - top-level credentialSalt도 반드시 보존한다.
   - credentialSalt는 vcCoreHash와 CredentialType 파생에 포함된다.

7. VC credentialType 재계산 로직은 Python PoC와 동일해야 한다.
   vc_core = VC without "credentialStatus" and without "proof"
   vc_core_hash = sha256(canonical_json(vc_core))
   credential_type_bytes = b"VC_STATUS_V1:" + vc_core_hash
   credential_type_hex = uppercase hex(credential_type_bytes)

8. VP 생성 시 embedded VC를 변경하지 않는다.
   - VC proof, credentialStatus, credentialSalt 모두 유지한다.
   - VP proof만 추가한다.

9. XRPL network 기본값:
   - 기본은 Testnet 또는 Devnet 중 프로젝트 설정으로 선택 가능하게 한다.
   - Mainnet은 기본 연결 금지.
   - Mainnet URL이 설정되면 명시적인 allow flag 또는 developer build setting 없이는 막는다.

권장 Android 구조:
- Kotlin
- Jetpack Compose
- MVVM 또는 작은 Clean Architecture
- modules/packages 예시:
  - wallet.crypto
  - wallet.did
  - wallet.vc
  - wallet.vp
  - wallet.xrpl
  - wallet.storage
  - wallet.ui
- 민감 키 저장:
  - Android Keystore를 우선 검토한다.
  - secp256k1 지원 여부와 DER ECDSA signature 호환성을 확인한다.
  - Keystore로 secp256k1이 곤란하면 MVP에서는 encrypted local storage를 사용하되, production risk를 명확히 문서화한다.

필수 기능:
1. Holder XRPL account 생성 또는 seed import
2. Holder DID signing key 생성
3. Holder DID Document 생성
4. DID Document URL 등록 흐름
5. VC 수신 및 저장
6. CredentialAccept 제출
7. VP 생성
8. QR/deep link/API 연동은 MVP 범위에서 하나만 선택해 구현한다.

테스트 요구사항:
- canonical JSON compatibility test
- credentialType compatibility test
- Python PoC에서 생성한 sample VC를 Android에서 검증하는 fixture test
- Android에서 생성한 VP를 Python verifier가 검증하는 cross-language test
- salt 변조 시 VC signature 검증 실패
- challenge/domain mismatch 시 VP 검증 실패
- CredentialAccept transaction은 Testnet/Devnet integration test로 분리

산출물:
- Android project
- README
- PoC compatibility document
- sample VC/VP fixtures
- Testnet 실행 방법
- Mainnet 금지 정책 설명

주의:
- production JSON-LD canonicalization/JOSE/COSE는 아직 구현하지 않는다.
- Android 앱은 Holder 역할에 집중한다.
- Issuer와 Verifier backend 기능은 구현하지 않는다.
```
