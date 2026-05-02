from xrpl_did_vc_poc.canonical import canonical_json, multihash_sha2_256


def test_canonical_json_stable():
    assert canonical_json({"b": 2, "a": {"y": 2, "x": 1}}) == canonical_json({"a": {"x": 1, "y": 2}, "b": 2})


def test_multihash_sha2_256():
    digest = multihash_sha2_256(b"hello")
    assert digest.startswith(bytes.fromhex("1220"))
    assert len(digest) == 34
