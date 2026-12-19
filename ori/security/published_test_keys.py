# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Public keys whose private seeds are published test material in this repository.

A trust anchor is an authority only while its private half is secret. Every seed under
`tests/`, in vectors, fixtures and source literals alike, is committed, so a signature from one of these keys proves
nothing about who produced the document. They exist to drive verifiers against
known material, and configuring one on a device makes that device accept forged
documents from anyone holding a clone.

`tests/test_published_test_keys.py` re-derives this set from tracked files, so
a newly committed seed cannot quietly escape it.

The set is **append-only**. A seed rotated out of the working tree stays in
history, so the key it derives stays forgeable and must stay refused. Nothing
here is ever removed, and no test asserts the set contains only what the
current tree publishes -- such a test would force exactly that removal. Over-
refusal costs nothing: these are 32-byte values, and a genuine key collides
with one at 2**-256.
"""

from __future__ import annotations

import base64
from typing import Final

PUBLISHED_TEST_KEYS_B64: Final[tuple[str, ...]] = (
    "/FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU=",
    "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=",
    "11l5O7wTooGagnx2rbb7qKSa7gB/SfLQmS2ZuCWtLEg=",
    "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    "2oeLH2iWhIDHoAntqe847XEfIkUdDPRM+aJbOOCMZSU=",
    "2pYbkMaZlp35lDDnY7XYhF/f2B0aYtuuJY7+PR1ree8=",
    "3UkccbXjj5bDqQk+kVriYxSiwHh76FemHG7fSqTynZQ=",
    "3eO8zsfzpmoRFfRdcg9NwTXDrnxOItyjj9se/WpJX/g=",
    "40KA2+9ma95zAz5d1A/A6JV02Rgpr395BlvWd46lYq8=",
    "53tOx4nuo+MBjtt6lPUvNhSwvYCRMWr+W7veXYXj9ho=",
    "5KoEo9B6i5O77+8jr/x0+USx57OuOd9T6lZ08nbGmTU=",
    "5m0jFaQCvLWPVVbttJn5XxJ6yxfdUVxWXHfTSxH1JHo=",
    "5zTqbCtiV95yNV5HKqBaTEh+a0Y8Ap7TBt8vAbVja1g=",
    "61BsPyV0FKzyV4l1VuGP4Rm9VBpslW0TJ+uh/y14TWk=",
    "6Qt+B4qE7/bRc0GIW4KRnJ82NyJdebPOHjQTJfkNrbw=",
    "8KUeT7aWM4DWbK2F4rBmyGGC14r6k35sdwrxrJWUGMI=",
    "8jXz8n+k3E5XJNkC3zkfvD7ly7VwVocJH4XKhqOVEIU=",
    "9xovdw1Qq8f+Ai16jBbe7WrLNQLBA8iZ4YPewbXhKIs=",
    "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
    "AW9lcP5P0YsIDx5uOp8sZhLtI8t/756T67mZ7ge7YDA=",
    "AzxyV2wRONolosiy1dfZb9ELvzdxZ3FHWoEhuyebYVg=",
    "B4gaTHsj0lpxWbV//NW6LV0f5BzJzJleJkjuTCS2R1Y=",
    "Bwv1MQyBzb4SFuwcSk89VoLtoIxdv8VUCz56CRyJBqw=",
    "CrAgZmX8jNhtTo4HCrUvdnp6OodmBJsvhp9mYPSUJWE=",
    "DDR976kScrPVYbNkFU4sE5i4TvamP/fY0V0OwaxLRgg=",
    "E9mQinCSWZLtVGAH0n9Q2mi6chfvYqw8ynhFKf8QRxw=",
    "F0VTtFbd38aQjsqxwQH+arIeK6oGF3lbfUOmNIKZP9U=",
    "F8t5+ytBIPKx7GXkGY1uCLKOgT/rAeSkAIObheGAgM4=",
    "GJXjiqJx5u3rMHdC/+j9Oq+GjF3JtwGkVF1A1Qff9bs=",
    "HNY17qbMID0mTraoDOjJhMx+9HqqIQGeHTJ7tBtM5OE=",
    "IQg8uWipaZ8dd26bQMu54oEoIfC8K+IcMmsIozyziaI=",
    "ISsBUTfR5kdSHqlN2GZTZhBISsdsejDtrO9lpx0rzXc=",
    "IVL40Zt5HSRFMkLhXy6rbLfP+ntqXtMAl5YOBpiB2xI=",
    "Ivwpd5Lwtv/Av8/bftsMCqFOAlo2XsDjQuhuOCnLdLY=",
    "JUO5L/EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0=",
    "JfesaOg3FSKaGKl9KxrgfFEpT81f7lKVKYlyub/iV/0=",
    "Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc=",
    "MDuQLAKHcKGgoKKge9YufwoWo+hCAasWfSxRuU1Uiwg=",
    "MFu6n+w+PkgGfsBJkVN6bO3uQv7s84xuOBmqWWyqw/g=",
    "My6+jSfLcyOzpAHBwTtd1kvMwOEOzaHCtdEaA3eaheU=",
    "NLTZBDFWy23PC+sKKUm3VZyUDSvLbb6MU6mzAnjjp0Y=",
    "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=",
    "P3cI1fXMK8YztZ0rOi7ZLnR5IgxvCK3iCL682FgKuTs=",
    "PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=",
    "Q3E9O3mqF1C9TbcBLOQybkupMh1RWDQ8l9DZ5gBaCm0=",
    "Q5wZa26VAc5P9gU61qcjZkesWKC87fxzTnint3Na0FE=",
    "QaMmVxav7tJR8e4u+vIB99Qi5tbM86Bo1RNhvREPk3k=",
    "R4nQzebuj1pjnCpAWhYvnecSZIH4InZKrOsLYoNNsUk=",
    "ResuoBzY3iwbRgN1Pkc/y/jgwTz6JR8os8VJS7fVizo=",
    "S4e0QUouas8N8+qUeCKRdp/2Ty1KOrCKAi+XzTMMvBo=",
    "Swz7WkiOjIwH7tr74ZfNkBgCFWhd/r7LQrrmchCu8VA=",
    "T9CZzNR9eJPf6ewkQU7LDZtUICMqrTDZHEZb4zy+ZcQ=",
    "TjyCNsr7q9+/D0cIba1PoVbM/R46kk73t66aZfmwX1g=",
    "UHGcObwxMf4BtFgJSPEdkPO3QDad3JebqkzVwXIMYsk=",
    "XwzxzHKy5w9O0fxMK4pzAOBC7K4sFGyY2MhSeDJkMr8=",
    "YPrnWXwt8Poy3IhuKtKg1TiJH8GnILbGpFwKXTIRKnc=",
    "aEYOvvOxOBZOx/2GEOlYAN91mPcPLy6n21FyrHTrwUQ=",
    "bw8O6z+/+SXGbQPhnc5I1e3J/+5RzSaucd055W9/3aI=",
    "dPyio7OJ+xpk2b9SzA3UwpZPOATAz3x1XoUTxtuBmNw=",
    "dqFZIESm5PURJlvKc6YE2QsFKdHfYCvjChmpJXZg0fU=",
    "fVnFYj3UCnSqTVoyrGRdOz+V2urkwiviVHbdakhvc4I=",
    "gUci3nHFsU50jf8yKuf3xBXO5Vh2ZJUpLNbEwKap3yg=",
    "hN32SUA++U/YtRZ5Ps/fMnZiBkMqLqxPubGumW0i/s8=",
    "i3R4U/RXjJd3QG1Tm9eZOVpvEY4KWTizN8iJJuC6yTE=",
    "i7BOHBuD3d8xH1vN33xQ7ePAgC9H7HluKhMc9BKY2fM=",
    "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=",
    "ivC0z71ruLNOSRqZ47jQ1QJrDBavwYc+Wb3DEk8RAwk=",
    "k50SoHCH2i/67jZrrlejkC4LBfFjGOyVWViNbUR0Hvg=",
    "kqTtBTA+2WEEAVU1Ql4u+PtwC+n6W7N4Fl6JhjRqfVA=",
    "m7RuylBhIn3Op/PwhqIPFYqrFWN34L8/F+Ou6QVrtDo=",
    "nYmHHqsN3pZV0GiZTuh1moseZN8LcmQyzafiw/TotnY=",
    "ncD5PLGaHZB2WOaVbZgsExrIPb2aqvMTpJLLoaM2Swo=",
    "nrnipCyE+VlyHkHP7iIj+EptRSYfYFxNRfoPjmlW1AE=",
    "oJql9HpnWYAv+VX43C0qFKXJnSO+l/hkEn/5ODRVpPA=",
    "p6AUVapAZu6TjqWaPBcfkB5Ibe3GO9g9sUaLpoFXvzc=",
    "pKGrnH8BeBE2DpxfGkCKufsr1x2rXr0frbO3FBeHplw=",
    "pSuSxRGoB58TMew3Gsksfpeubq27SvARr1hPVBDxNHo=",
    "q0WLrEUYUT+F98MCp9DvmWoN2AIthUhMiVMGvRJcADg=",
    "re9UtMmzQkrgoi+3Qj3/kXYs7jh+XVRX+T6N6mnwYMc=",
    "sYEKF7pAMFkrtTK4BRq8cr+gYoIOVyS43bf/hi+svc4=",
    "skkdlQKuKGMKK6yy4MdFEP/N0yjDNP8+E5PnWy0x59w=",
    "wGlTlhWM04I+ailc3+2iOiKSKWq8c6XlRBNVvxzYi5Q=",
    "xoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=",
    "yFOtDwzSthmuqSzuxP1Wok1kmdWEznklfkXP2BObYKc=",
    "ylfu0w5KcnTvTGSPVvWPiAsg0solcl2eXBPIPAjAmus=",
    "zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o=",
)

# Each key under both signs of x: its seed's holder signs under the negation
# too, with -a, so a check that knows the key by its bytes must know both.
PUBLISHED_TEST_KEYS: Final[frozenset[bytes]] = frozenset(
    variant
    for key in PUBLISHED_TEST_KEYS_B64
    for raw in (base64.b64decode(key),)
    for variant in (raw, raw[:31] + bytes([raw[31] ^ 0x80]))
)


def is_published_seed(seed: bytes) -> bool:
    """Whether a private seed derives a key this repository publishes.

    The refused set holds public keys, because the boundaries it was written for
    receive public material. A boundary receiving the private half derives the
    key and asks here, so there is one list rather than two that could drift.

    Deliberately no exception handling: a seed whose key cannot be derived is
    not a seed that may be used, and swallowing that would let a signing key
    through on the one path where the check could not be made. Callers wrap this
    in their own refusal so the failure keeps their vocabulary.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    public = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    return public in PUBLISHED_TEST_KEYS
