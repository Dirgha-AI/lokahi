"""BLAKE3-256 (pure Python, unkeyed) — stdlib-only fallback for the witness layer.

Used when the optional ``blake3`` wheel is not installed so witness
verification still runs zero-install. The algorithm is the same one already
shipped in ``tools/hetu_ingest.py`` for the Layer-1 adapter; this module exposes
the small ``blake3(data).digest()`` / ``.hexdigest()`` surface the verifier
calls.
"""

from __future__ import annotations

import struct

_MASK32 = 0xFFFFFFFF
_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
       0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_CHUNK_LEN = 1024
_BLOCK_LEN = 64


def _rotr32(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & _MASK32


def _g(state: list, a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state: list, m: list) -> None:
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(cv, block_words, counter: int, block_len: int, flags: int) -> list:
    state = (
        list(cv)
        + list(_IV[:4])
        + [counter & _MASK32, (counter >> 32) & _MASK32, block_len, flags]
    )
    m = list(block_words)
    for _ in range(7):
        _round(state, m)
        m = [m[i] for i in _MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _words(block: bytes) -> list:
    padded = block + b"\x00" * (_BLOCK_LEN - len(block))
    return list(struct.unpack("<16I", padded))


class _Output:
    __slots__ = ("input_cv", "block_words", "counter", "block_len", "flags")

    def __init__(self, input_cv, block_words, counter, block_len, flags):
        self.input_cv = input_cv
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> list:
        return _compress(
            self.input_cv, self.block_words, self.counter, self.block_len, self.flags
        )[:8]

    def root_bytes(self, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            words = _compress(
                self.input_cv, self.block_words, counter, self.block_len, self.flags | _ROOT
            )
            out += struct.pack("<16I", *words)
            counter += 1
        return bytes(out[:length])


def _chunk_output(data: bytes, counter: int) -> _Output:
    cv = list(_IV)
    blocks = [data[i:i + _BLOCK_LEN] for i in range(0, len(data), _BLOCK_LEN)] or [b""]
    for index, block in enumerate(blocks):
        flags = 0
        if index == 0:
            flags |= _CHUNK_START
        if index == len(blocks) - 1:
            flags |= _CHUNK_END
            return _Output(cv, _words(block), counter, len(block), flags)
        cv = _compress(cv, _words(block), counter, len(block), flags)[:8]
    raise AssertionError("unreachable")  # pragma: no cover


def _subtree_output(data: bytes, chunk_start: int) -> _Output:
    if len(data) <= _CHUNK_LEN:
        return _chunk_output(data, chunk_start)
    total_chunks = (len(data) + _CHUNK_LEN - 1) // _CHUNK_LEN
    left_chunks = 1 << ((total_chunks - 1).bit_length() - 1)
    left_len = left_chunks * _CHUNK_LEN
    left_cv = _subtree_output(data[:left_len], chunk_start).chaining_value()
    right_cv = _subtree_output(data[left_len:], chunk_start + left_chunks).chaining_value()
    return _Output(list(_IV), list(left_cv) + list(right_cv), 0, _BLOCK_LEN, _PARENT)


class _Hash:
    __slots__ = ("_data",)

    def __init__(self, data: bytes) -> None:
        self._data = bytes(data)

    def digest(self, length: int = 32) -> bytes:
        return _subtree_output(self._data, 0).root_bytes(length)

    def hexdigest(self, length: int = 32) -> str:
        return self.digest(length).hex()


def blake3(data: bytes) -> _Hash:
    return _Hash(data)
