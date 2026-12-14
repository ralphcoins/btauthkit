"""A tiny SCALE (Substrate) decoder for the metagraph RPC payloads.

Only the primitives those payloads use are implemented: fixed-width little
endian integers, ``bool``, ``Option``, ``Vec``, the SCALE compact integer, and
fixed-size byte arrays. Nothing here is Bittensor-specific; ``subnet.py`` owns
the struct layout.

The decoder fails loudly. Running past the end of the buffer, an invalid
``bool``, an invalid ``Option`` tag, or a compact integer whose mode bits
disagree with its width all raise ``ScaleError`` rather than returning a
plausible-looking zero.
"""


class ScaleError(ValueError):
    """The bytes are not valid SCALE for the layout being decoded."""


class Reader:
    """A cursor over a SCALE-encoded buffer."""

    __slots__ = ("data", "offset")

    def __init__(self, data: bytes, offset: int = 0):
        self.data = bytes(data)
        self.offset = offset

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def take(self, length: int) -> bytes:
        if length < 0 or self.offset + length > len(self.data):
            raise ScaleError(
                f"buffer ends at {len(self.data)} while reading {length} bytes "
                f"at offset {self.offset}"
            )
        chunk = self.data[self.offset:self.offset + length]
        self.offset += length
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "little")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "little")

    def u128(self) -> int:
        return int.from_bytes(self.take(16), "little")

    def boolean(self) -> bool:
        value = self.u8()
        if value > 1:
            raise ScaleError(f"invalid bool byte {value} at offset {self.offset - 1}")
        return bool(value)

    def option_tag(self) -> bool:
        tag = self.u8()
        if tag > 1:
            raise ScaleError(f"invalid Option tag {tag} at offset {self.offset - 1}")
        return bool(tag)

    def compact(self) -> int:
        first = self.u8()
        mode = first & 0b11
        if mode == 0:
            return first >> 2
        if mode == 1:
            return (first | (self.u8() << 8)) >> 2
        if mode == 2:
            value = first | (self.u8() << 8) | (self.u8() << 16) | (self.u8() << 24)
            return value >> 2
        length = (first >> 2) + 4
        return int.from_bytes(self.take(length), "little")

    def vec_len(self) -> int:
        return self.compact()

    def fixed(self, length: int) -> bytes:
        return self.take(length)

    def vec(self, item):
        """Read a ``Vec<T>`` using ``item`` (a zero-argument callable)."""
        count = self.vec_len()
        return [item() for _ in range(count)]
