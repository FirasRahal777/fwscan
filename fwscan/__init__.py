import re

from ._core import entropy, find_crypto, vectors

__all__ = ["analyze", "entropy", "find_crypto", "vectors"]

SUSPICIOUS = re.compile(rb"pass|secret|token|key|debug", re.IGNORECASE)


def analyze(data: bytes, base: int = 0x08000000, block: int = 1024) -> dict:
    sp, reset, valid = vectors(data, base)
    return {
        "size": len(data),
        "vectors": {"sp": sp, "reset": reset, "valid": valid},
        "crypto": [{"name": n, "address": base + off} for n, off in find_crypto(data)],
        "strings": [
            {"address": base + m.start(), "text": m.group().decode()}
            for m in re.finditer(rb"[ -~]{4,}", data)
            if SUSPICIOUS.search(m.group())
        ],
        "entropy": [
            {"address": base + i, "bits": round(entropy(data[i:i + block]), 2)}
            for i in range(0, len(data), block)
        ],
    }
