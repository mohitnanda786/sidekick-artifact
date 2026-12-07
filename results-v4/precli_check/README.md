# Precli positive-control check (Precli 0.8.6)

- `precli_doc_example.py` is Precli's own documented PY005 example. **Precli flags it** (PY005, 1 error).
- `hmac_new_patterns.py` holds `hmac.new(key, msg, sha256).hexdigest() == sig` and `hmac.new(...).digest() == sig`. **Precli reports nothing.**

So Precli runs correctly in our setup. Its PY005 rule matches the `hmac.digest(...)` form but not the `hmac.new(...)` forms used by the evaluated code.
