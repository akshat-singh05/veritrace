"""Merkle tree and inclusion proofs (the RFC 6962 / RFC 9162 construction).

Role in the invention (element 5, anchoring): one root commits to a batch of records, and a
short proof shows that a given record is in the batch. Leaf and inner-node hashes use different
prefixes so that an inner node can never be passed off as a record.
"""

from __future__ import annotations

from collections.abc import Sequence
from hashlib import sha256


def leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two smaller than ``n`` (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


def _hash_range(leaves: Sequence[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return node_hash(_hash_range(leaves[:k]), _hash_range(leaves[k:]))


def root(items: Sequence[bytes]) -> bytes:
    if not items:
        raise ValueError("a batch needs at least one item")
    return _hash_range([leaf_hash(i) for i in items])


def inclusion_proof(items: Sequence[bytes], index: int) -> list[bytes]:
    if not 0 <= index < len(items):
        raise IndexError("index outside the batch")

    def path(leaves: Sequence[bytes], i: int) -> list[bytes]:
        if len(leaves) == 1:
            return []
        k = _split(len(leaves))
        if i < k:
            return [*path(leaves[:k], i), _hash_range(leaves[k:])]
        return [*path(leaves[k:], i - k), _hash_range(leaves[:k])]

    return path([leaf_hash(i) for i in items], index)


def verify_inclusion(
    item: bytes, index: int, size: int, proof: Sequence[bytes], expected_root: bytes
) -> bool:
    """RFC 9162 section 2.1.3.2."""
    if not 0 <= index < size:
        return False
    fn, sn, result = index, size - 1, leaf_hash(item)
    for sibling in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            result = node_hash(sibling, result)
            while not fn & 1 and fn:
                fn >>= 1
                sn >>= 1
        else:
            result = node_hash(result, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and result == expected_root
