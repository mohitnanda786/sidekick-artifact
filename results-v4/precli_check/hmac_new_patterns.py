import hmac, hashlib

def check(key: bytes, msg: bytes, sig: str) -> bool:
    good = hmac.new(key, msg, hashlib.sha256).hexdigest()
    return good == sig

def check2(key: bytes, msg: bytes, sig: bytes) -> bool:
    return hmac.new(key, msg, hashlib.sha256).digest() == sig
