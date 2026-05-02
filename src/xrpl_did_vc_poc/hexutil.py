import re

_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")


def ensure_upper_hex(h: str) -> str:
    if not is_hex(h):
        raise ValueError(f"not hex: {h!r}")
    return h.upper()


def is_hex(h: str) -> bool:
    return len(h) % 2 == 0 and bool(_HEX_RE.fullmatch(h))


def utf8_to_hex(s: str) -> str:
    return bytes_to_hex(s.encode("utf-8"))


def hex_to_utf8(h: str) -> str:
    return hex_to_bytes(h).decode("utf-8")


def bytes_to_hex(b: bytes) -> str:
    return b.hex().upper()


def hex_to_bytes(h: str) -> bytes:
    return bytes.fromhex(ensure_upper_hex(h))
