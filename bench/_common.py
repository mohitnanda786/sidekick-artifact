"""Shared helpers for benchmark Lambda handlers."""


def resp(code, body):
    return {"statusCode": code, "body": body}


def loop_equal(provided, secret):
    """Early-exit character comparison (the vulnerable idiom)."""
    if len(provided) != len(secret):
        return False
    for i in range(len(secret)):
        if provided[i] != secret[i]:
            return False
    return True
