"""Invertible mapping between fuzzer byte strings and handler argument tuples.

Fields are UTF-8 strings joined by NUL bytes. Missing fields decode as "",
extra fields are ignored, and NUL characters inside a field become \x01 when
encoding, so encode(decode(x)) is a fixed point.
"""

SEP = b"\x00"


def decode(data: bytes, n_fields: int):
    parts = data.split(SEP)
    parts += [b""] * (n_fields - len(parts))
    return [p.decode("utf-8", "replace") for p in parts[:n_fields]]


def encode(fields) -> bytes:
    return SEP.join(str(f).replace("\x00", "\x01").encode("utf-8", "surrogatepass")
                    for f in fields)
