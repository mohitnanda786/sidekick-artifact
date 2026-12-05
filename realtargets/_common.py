"""Shared helpers for real-code harnesses: map library outcomes to a Lambda-style response."""


def ok(body="ok"):
    return {"statusCode": 200, "body": body}


def denied(exc=None):
    # Frameworks typically return a generic 401; we expose only the exception class,
    # which does not depend on the secret for invalid inputs.
    return {"statusCode": 401, "body": type(exc).__name__ if exc else "denied"}
