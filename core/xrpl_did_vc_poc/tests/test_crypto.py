from xrpl_did_vc_poc.crypto import generate_private_key, private_key_to_jwk, public_key_from_jwk, sign_der_base64url, verify_der_base64url


def test_secp256k1_sign_verify_round_trip():
    key = generate_private_key()
    public_key = public_key_from_jwk(private_key_to_jwk(key))
    signature = sign_der_base64url(key, b"message")
    assert verify_der_base64url(public_key, signature, b"message")
    assert not verify_der_base64url(public_key, signature, b"tampered")
