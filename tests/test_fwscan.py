import struct

import pytest

from fwscan import analyze, entropy, find_crypto, vectors


def test_entropy_limits():
    assert entropy(b"") == 0
    assert entropy(bytes(1000)) == 0
    assert entropy(bytes(range(256)) * 4) == pytest.approx(8.0)


def test_vector_table():
    image = struct.pack("<II", 0x20020000, 0x08000009) + bytes(8)
    assert vectors(image, 0x08000000) == (0x20020000, 0x08000009, True)
    assert not vectors(image, 0x08008000)[2]  # wrong load address
    assert not vectors(b"abc", 0x08000000)[2]  # too short


@pytest.mark.parametrize("name, table", [
    ("AES S-box", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    ("SHA-256 round constants",
     struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)),
    ("CRC-32 table", struct.pack("<4I", 0, 0x77073096, 0xEE0E612C, 0x990951BA)),
])
def test_finds_planted_table(name, table):
    assert find_crypto(b"\xff" * 37 + table + b"\xff" * 5) == [(name, 37)]
    assert find_crypto(table[:-1]) == []


def test_reports_suspicious_strings():
    r = analyze(b"\x00hello world\x00admin_password=1234\x00")
    assert [s["text"] for s in r["strings"]] == ["admin_password=1234"]
