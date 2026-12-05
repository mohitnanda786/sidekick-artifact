"""Atheris (libFuzzer) harness: python -m sidekick.harness <target> [libFuzzer args]."""
import importlib
import sys

import atheris

from sidekick.encoding import decode

TARGET = sys.argv.pop(1)

with atheris.instrument_imports(include=["bench"]):
    mod = importlib.import_module("bench." + TARGET)

N = len(mod.FIELDS)


def test_one_input(data: bytes):
    args = decode(data, N)
    try:
        mod.entry(*args)
    except Exception:  # a Lambda would turn this into a 500; not a finding here
        pass


atheris.Setup(sys.argv, test_one_input)
atheris.Fuzz()
