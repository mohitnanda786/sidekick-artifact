"""Held-out (post-registration): signxml HMAC signature verification, CVE in signxml < 4.0.4.

Library harness: runs the installed signxml (4.0.3 vulnerable, 4.0.4 fixed; one virtualenv per
version, see results-v3). A document is signed once with HMAC-SHA256 under the secret key; the
input replaces the SignatureValue. In 4.0.3 the verifier compares `raw_signature ==
signer.finalize()`; in 4.0.4 it calls `signer.verify(raw_signature)` (constant time).
"""
import base64
import os

from lxml import etree
from signxml import SignatureConfiguration, SignatureMethod, XMLSigner, XMLVerifier
from signxml.exceptions import InvalidSignature

TRACE_PACKAGES = ["signxml"]
ADVISORY = {"cve": "PYSEC-2026-1922", "pkg": "signxml", "kind": "string-compare", "heldout": True}
HMAC_KEY = os.environ.get("RC_SIGNXML_KEY", "hmac-K3y-signxml-77")

_root = etree.fromstring(b"<Order><Item>42</Item></Order>")
_signed = XMLSigner(signature_algorithm=SignatureMethod.HMAC_SHA256).sign(_root, key=HMAC_KEY.encode())
_NS = {"ds": "http://www.w3.org/2000/09/xmldsig#"}
_GOOD = base64.b64decode(_signed.find(".//ds:SignatureValue", _NS).text).decode("latin-1")
_CFG = SignatureConfiguration(require_x509=False, signature_methods=frozenset({SignatureMethod.HMAC_SHA256}))

FIELDS = ["signature"]
SEEDS = [["AAAA"], [""], ["signature"]]
DIRECT = {"near": [_GOOD[:-1] + ("a" if _GOOD[-1] != "a" else "b")], "far": ["\x00" * len(_GOOD)]}


def entry(signature: str) -> dict:
    doc = etree.fromstring(etree.tostring(_signed))
    sv = doc.find(".//ds:SignatureValue", _NS)
    sv.text = base64.b64encode(signature.encode("latin-1", "replace")).decode()
    try:
        XMLVerifier().verify(doc, require_x509=False, hmac_key=HMAC_KEY.encode(), expect_config=_CFG)
        return {"status": 200}
    except InvalidSignature:
        return {"status": 401}
    except Exception:  # noqa: BLE001  malformed input
        return {"status": 400}
