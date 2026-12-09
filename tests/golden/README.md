# Commissioned safety binding — vector tools

Authoring and checking tools for the v2 corpus, defined by
`ori-specs/commissioned-safety-binding/v2.md` and carried by v3. The contract repository holds the
authority. `tests/vectors/commissioned_safety_binding/` is a vendored copy whose
`MANIFEST.json` records the ori-specs commit it came from and the digest of the
file; `scripts/refresh-evidence-vectors.sh` compares both against ori-specs in
CI, which is what detects upstream drift. Nothing here re-derives that.

`generate_commissioned_binding_vectors.py` reproduces the corpus byte-for-byte,
so a proposed change can be regenerated and reviewed rather than hand-edited.
There is no default write path: a consumer repository must not be able to
regenerate its own expectations casually, since the point of a vendored corpus
is that it came from the contract rather than from us.

    python tests/golden/generate_commissioned_binding_vectors.py --check CORPUS
    python tests/golden/generate_commissioned_binding_vectors.py --output PATH

`verify_commissioned_binding_vectors.py` drives the runtime's verifier, written
from the contract text, which shares no code with the generator, over the
three corpora of `commissioned-safety-binding/v3.md`. v2's corpus is v2's form, which
v3's front end refuses, so it is driven through the stages after `authority`
from the parsed document: the proof rules, the revision rule, and the bounds,
disambiguation, inventory and posture checks; the three cases v3's
circuit-leg response rule decides differently are left out. v3's proof corpus
restates them and proves that rule, driven the same way. v3's signature-set corpus is
driven through the real entry points and proves the stages v3 changes: the
grammar's v3 members, the signature set, key selection and authority. Each
reject case is asserted at exactly its declared stage. The suite drives it
through `tests/test_commissioned_binding_vectors.py`; it also runs standalone.

    python tests/golden/verify_commissioned_binding_vectors.py \
        V2_CORPUS V3_CORPUS V3_PROOF_CORPUS

It is a thin driver now: the verifier it exercises is the runtime's own,
`ori/security/commissioning/binding.py`, which is the first consumer of the
contract. The generator still shares no code with it.

Both tools are Python, so this is reproduction without language independence.
It demonstrates internal consistency and catches design errors; it does not
show the canonical-byte rules are unambiguous across Python, Go and C, which is
the actual interoperability boundary. The contract does not ratify until a
non-Python implementation reproduces these bytes.
