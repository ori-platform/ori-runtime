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
import hashlib
from typing import Final

PUBLISHED_TEST_KEYS_B64: Final[tuple[str, ...]] = (
    "/FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU=",
    "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=",
    "11l5O7wTooGagnx2rbb7qKSa7gB/SfLQmS2ZuCWtLEg=",
    "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
    "1PdSCamHr3rCi5birtYDWmNYXHR5ptlftmu8R5H1nXg=",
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
    "8EdDg9PPN3WjbXJ1/pRbYdibszO8fIoz1WedDMiL8wc=",
    "8KUeT7aWM4DWbK2F4rBmyGGC14r6k35sdwrxrJWUGMI=",
    "8StZebkAomTw0ZxDsc8o8iEwxFTYp9gXoXKAeT1Kb0s=",
    "8jXz8n+k3E5XJNkC3zkfvD7ly7VwVocJH4XKhqOVEIU=",
    "9xovdw1Qq8f+Ai16jBbe7WrLNQLBA8iZ4YPewbXhKIs=",
    "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
    "AW9lcP5P0YsIDx5uOp8sZhLtI8t/756T67mZ7ge7YDA=",
    "Ae3ndd/7zjXrFjcin+Iru12DE8aJl1d9PY/fu8FqEDQ=",
    "AzxyV2wRONolosiy1dfZb9ELvzdxZ3FHWoEhuyebYVg=",
    "B4gaTHsj0lpxWbV//NW6LV0f5BzJzJleJkjuTCS2R1Y=",
    "Bwv1MQyBzb4SFuwcSk89VoLtoIxdv8VUCz56CRyJBqw=",
    "CrAgZmX8jNhtTo4HCrUvdnp6OodmBJsvhp9mYPSUJWE=",
    "DDR976kScrPVYbNkFU4sE5i4TvamP/fY0V0OwaxLRgg=",
    "E9mQinCSWZLtVGAH0n9Q2mi6chfvYqw8ynhFKf8QRxw=",
    "F+T1M4yi5Tm/Q7RHR00QkUep7+VMw5ICWe6bLpCDrjg=",
    "F0VTtFbd38aQjsqxwQH+arIeK6oGF3lbfUOmNIKZP9U=",
    "F8t5+ytBIPKx7GXkGY1uCLKOgT/rAeSkAIObheGAgM4=",
    "GA4iLHvlQU5wfv7XDiv+9wUbmHdbWKXbVP7nUAuiwfE=",
    "GJXjiqJx5u3rMHdC/+j9Oq+GjF3JtwGkVF1A1Qff9bs=",
    "H0TLn0aODMKu0sZqQfmtijx/TUn1Q0AndbucSIpAP9Y=",
    "HNY17qbMID0mTraoDOjJhMx+9HqqIQGeHTJ7tBtM5OE=",
    "IQg8uWipaZ8dd26bQMu54oEoIfC8K+IcMmsIozyziaI=",
    "ISsBUTfR5kdSHqlN2GZTZhBISsdsejDtrO9lpx0rzXc=",
    "IVL40Zt5HSRFMkLhXy6rbLfP+ntqXtMAl5YOBpiB2xI=",
    "Ivwpd5Lwtv/Av8/bftsMCqFOAlo2XsDjQuhuOCnLdLY=",
    "JUO5L/EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0=",
    "JfesaOg3FSKaGKl9KxrgfFEpT81f7lKVKYlyub/iV/0=",
    "K0+SmHDMWVC/jZpfmsuqVweDRdq9DHK8bGMXyRZZwgU=",
    "KVpALE4fRLcTE/YW8SjJ/lBlj73/Lr4AYu6hNkptnCk=",
    "Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc=",
    "MDuQLAKHcKGgoKKge9YufwoWo+hCAasWfSxRuU1Uiwg=",
    "MFu6n+w+PkgGfsBJkVN6bO3uQv7s84xuOBmqWWyqw/g=",
    "My6+jSfLcyOzpAHBwTtd1kvMwOEOzaHCtdEaA3eaheU=",
    "NLTZBDFWy23PC+sKKUm3VZyUDSvLbb6MU6mzAnjjp0Y=",
    "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=",
    "P3cI1fXMK8YztZ0rOi7ZLnR5IgxvCK3iCL682FgKuTs=",
    "PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=",
    "PyF2KfTdF6xgrYiJ5oTJF/w5OZo0tnxEj+Uurvp70Q8=",
    "Q3E9O3mqF1C9TbcBLOQybkupMh1RWDQ8l9DZ5gBaCm0=",
    "Q5wZa26VAc5P9gU61qcjZkesWKC87fxzTnint3Na0FE=",
    "QaMmVxav7tJR8e4u+vIB99Qi5tbM86Bo1RNhvREPk3k=",
    "R4nQzebuj1pjnCpAWhYvnecSZIH4InZKrOsLYoNNsUk=",
    "ResuoBzY3iwbRgN1Pkc/y/jgwTz6JR8os8VJS7fVizo=",
    "S4e0QUouas8N8+qUeCKRdp/2Ty1KOrCKAi+XzTMMvBo=",
    "Swz7WkiOjIwH7tr74ZfNkBgCFWhd/r7LQrrmchCu8VA=",
    "T9CZzNR9eJPf6ewkQU7LDZtUICMqrTDZHEZb4zy+ZcQ=",
    "TF/qA8xZ7gbUz+2jfEdT0vLiEsS+Gyml1HGGa9D2Kzs=",
    "TjyCNsr7q9+/D0cIba1PoVbM/R46kk73t66aZfmwX1g=",
    "UHGcObwxMf4BtFgJSPEdkPO3QDad3JebqkzVwXIMYsk=",
    "XwzxzHKy5w9O0fxMK4pzAOBC7K4sFGyY2MhSeDJkMr8=",
    "YPrnWXwt8Poy3IhuKtKg1TiJH8GnILbGpFwKXTIRKnc=",
    "aEYOvvOxOBZOx/2GEOlYAN91mPcPLy6n21FyrHTrwUQ=",
    "bul6Oqy7elbxY7L5elClt+PyLHAhnuLP0zsu+ejRQwg=",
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
    "rCyvxB+Qk0+OaOBj/j44XqUNW0LR1Qi1VaIpB5axCqE=",
    "re9UtMmzQkrgoi+3Qj3/kXYs7jh+XVRX+T6N6mnwYMc=",
    "sYEKF7pAMFkrtTK4BRq8cr+gYoIOVyS43bf/hi+svc4=",
    "skkdlQKuKGMKK6yy4MdFEP/N0yjDNP8+E5PnWy0x59w=",
    "vnuN6lLQMDc0oxv5q0kFwOKvsfPIbr4RTVGcMju1eBY=",
    "wGlTlhWM04I+ailc3+2iOiKSKWq8c6XlRBNVvxzYi5Q=",
    "x9mdR0TbZggBAnxKV9AnvqmEskP5YMy0CDabN9j3qFY=",
    "xoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=",
    "yFOtDwzSthmuqSzuxP1Wok1kmdWEznklfkXP2BObYKc=",
    "ybdLMv6BzWDncZsEzWIvoWRyxnyi++K5U/XrGburyQU=",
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


# SHA-256 of each ML-DSA-65 public key a published seed derives: the same
# 32-byte seeds as above, under ML-DSA.KeyGen_internal. Digests, because a key
# is 1952 bytes. Append-only, like the list above.
PUBLISHED_ML_DSA_65_KEY_SHA256: Final[frozenset[str]] = frozenset(
    (
        "01d49c7013b1eb414d51e5d5ca01e53988af1329512e71bcbe2b3260dad3edf2",
        "027f1bc8d93b19a933f36ddd863739684af5d9ec1223c568114ace92d5880ed2",
        "038ac795d20158e76eb81acff2c81c3350140ef26504e9627b2e1d460d03d8d5",
        "0404577438edbddd1cbf4a38bd3f2263d61ccd0f572f07d25227d7deb0a55e67",
        "0529120d7e0d8b55b276adb78453da57d622fa8b49fce6eac894cf19eb551b46",
        "0575d15a041b8b573635522018f2d25d0cc1c1d6d5295da66c52e12bc29402fc",
        "0783c84217bbf7143436c3d8d7784d83ca5d42929e0a1fcd87b1955a8149493e",
        "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911",
        "09fd13baf0392e1c4ba71bab6bddda975b337e00b0a2562d9aabaab47fae2111",
        "0ffc3767f069676a2d52145f1450ea3c67781e538500c3366c7cba336ab5cd53",
        "1007f1d0fca243f45385193f2d66b11f5e936d97dd4372ead2f5fc3373b1f5bd",
        "11cbc79dc60f3652a7b5fe6e74af39be90bddd8ef618142b8a87ccd8eb707ae8",
        "1274c226c98632c4a7d04da73d0561496f7d71e5deeaba6124bbadf601b1fae6",
        "12f166e593d0873e390241f577b29b8bd929f92df45b5e2740f72165a48c3587",
        "16103e497edd2d13f984d75c170e6f2773f4679b36de8b551297cf79b56c0c0e",
        "1825ffe2c354bea630dc9885bb623895bf1d4ee4b60672093b7e6d492f693dae",
        "19c08026067879c04eccb3271578a2a51713e9aa8003267b33fa7e1cf17bb37b",
        "1aa769844f4b20f3e5c58bdadb99d22cef3f3cf618a2222d07e1177f05a1a0c6",
        "1b40ef7186e3e73f1522613080e61d2b533aae953b60cc14b12b88b8bb49f525",
        "1f1d973d6ed831ffa07334e56e12c1fdf51b8db12ea558d22142b1c046c288af",
        "23efe26c7f507e4e09ef224f8c057b194ce7a4a1bd3028b4759d156eb1ccf7c0",
        "2bb893004d2e722e7bff9284ce41ec23878b842b69db5d295a12c0135d486a40",
        "2f1231ceef4cc1c20493b9272a83a65344ff8ae6ac4df969311a03ccdeed0062",
        "2f40048b7202cf1d33e0af88f0695e076d00fea5be3d201d667021afe09c23c1",
        "33a75f16dba48967290cff32f0115f42fc082ab4f1dff242945f760c09c4ef8e",
        "3d99779767faa944cfab594a4f4d720fbe433f6aafe0cde8553c954179200227",
        "408071bcaf4fe051b0b68f8e5b2a9dbbc15dabd9440757bf197a677bbca50b9b",
        "41bcfb65e4f344de4e9c60b437e13c50786758fd04bb116412f2eb43b2ea50e0",
        "439631717363c986b0bc4e986ae6d995f520d60e2ca43c34e137d6819d38fe97",
        "468411f244871352f5c731840f2957a80eaf154862bf76d0139b8ff9516c7406",
        "47b675596ec4b3a716de9ec95ae7556a995ff231fa847150d45d0f92b16c2fbf",
        "481768167dc09796f5029cc7046fa3267dfe4ff6474f32cca0e3e0bc36ea111e",
        "48a95d1806d91e7948aac184cc09370552814270cd8aa9228e61d6e881ed02da",
        "4b6e09dee8a8672e7e60394e4ad80ec9329171f676ccdbfb3c0289d218312111",
        "4da94d3de083f5ba41bf689a56c4a73cbbcaa622c40193f8beec330aacc16374",
        "4f6a2ce3c96ef382108cd4174b9b3ee86c26d6449bc1119feba3e8df22252130",
        "5005db458854a08d9ba4377387e351d8c89f66f420396e532a4a4e3b5e4a1728",
        "52dd3430281b74ec6aa641270ccedcbe65786b2228b91d7c8b9cb0f2a82655e4",
        "55d309d0222a5dbfd713e1fc00eb7a56ec77de80d190342fc4e4cff5065bd135",
        "580b84d87fc404815a6c0f180b279a32e27f9dd5dc310e6e4626531b92954cfd",
        "5f5c31635ae18f6e468656b9bf82f79dc9d572867cd14f1bea3e8dd3c5a175f7",
        "60512e655b714b912bfc2aeade4da5a2d681f38f420dbfc7dc8e5ae71605c8a2",
        "6433a8f517381f37ee4cf0fb14af6ab6450244c11e50e2d14b570fa610e9e153",
        "69db7b6c80d660d2d04fd1f7599d1adeff97cf225d594ae6c2bef3a9694b44a3",
        "6a9ad5c9f938bb0ae80771080b97fa93a94f3034995353db67a1b197def4eb59",
        "6b0a4ad66d7d5d37d19e9447168a07ee4425cac3893f134d9fd22ebfa2496806",
        "6ce6169bbe7331f680ceb14ccc36e2062d8c605e23af83601373aeac816b583a",
        "6e89979fa31c023ccfad673164c01bd38254114aaa3f1ff2b82a5224a69f9761",
        "6f0eeb592fcf46bbe03ff080ed9b7db54bc6c2aed9358323873a12bfda6c796a",
        "708b192e9299636735aed1685a14279fc39b5efebcdb9e698a257d483fb674b0",
        "791d745906b52d3500e7ebb784c197ffa80ca63f81153a77703defc684841a6b",
        "7c31bcb4bc72021e28707b00664ce734eb155c59e959f726249d43a84d5e6f38",
        "7fef8cce6b434b28fec322441250b7bc2532ad19b0a77ee2a01d66c21a4923e2",
        "8208ee4826301dfc0b07a3d7bbfeb7cc698e60c1771d05ce02f0a63367eae32b",
        "82b9bd7aa4317d527bd93a06b41c21a4dd8fc2fd0a310ff76ac0474a2bbcf855",
        "83ee80fcbcaf4872ed023e55cb10d7a2b4f1336a182115ea9c000f7449a7a9b0",
        "8505c4e61eec2980c5fe23d7ca50a5a47672339d52aa1c15eed4297f3abecc61",
        "8dd285841d9fb8864b4d2f66ba7e07f21d8ef3e085089f777d1b3e3f263a0fb2",
        "8e50996aea21639a1a8b0e749888e0f10ab908c8ecc6e751dfbf528c565907e7",
        "908e55cb7e8cb23b0d9fea0713fd38023ea3078d337fbd112193cbc9a1f46c43",
        "92d37b80873938abea858554fe159916b65ca8dceb11e9b783fe29e045e60997",
        "985ef8763b1eb7f9b05d535735924b7d9fbf20ada3304c0bfdd78db8c9889eae",
        "98b9358f40068401bee4eb0e90b4f25e905cbb35d6601fb0962cb03bbbdd4a79",
        "99fcee80688153a32503df4f0529932ac65b5542d030e91c46b7076a11a7fff2",
        "9cb7479e498f77e726e9c2f5730e981a0ef6b4df9e98bd63446820ccfddf95f7",
        "9fe9f28b791f2fcbefb312ca2709182577f16dbb7aa7dfb4aa4e9d28a200d3ef",
        "a01b79cf383d40819a0dcbc9f8d05a1ddf85794e7cb0433b393e9eb4efda5aca",
        "a096b2f653b0a3ab76647eff1ba1fd9bf233c608accaa9e849a0f624d0ce02c3",
        "a4385a2a47124110ed14a1c99dedc8c9c51e74d98f5e07f89a2999c04f018b5f",
        "a52f8b1742c6026c40c92a2ddb662fde18af8f058ce89c3259073f0ae6e9e758",
        "a7a132ae942e5e003e91d7770b17c867366239e5cb6b5fa3b175fba0ba8aa638",
        "a83b050c9aa88f6e891a1ac97ec90755283215932b313607c30e1f7a62b145c9",
        "aa1a52f1836b4219ca6a8217cb8a2f074c8f3140ca046e5e3fea5740cf644c93",
        "accc50ec0bce614855e62e04741f54367add7a6ec074db7369f7484e6067e224",
        "ae197240d0984ae6e333e0955e091f927fdc1ebc85d9785dc8befda27d8bca54",
        "bc7f231c742fa157f14d50521fffef5ceb85e659657225330bc03eb372a08397",
        "c07151717e08ab8196548deed421ca1549d33dca22c952c150453bd2f143aad0",
        "c1f4a9647ca87f13ac5d2fb8cfaa4d3c40f89793171e13cd2130c1c44efbc19f",
        "c351e4018b1efc769914d5262f04dea1c34b29a55e864300ca9d02ffe7417f3c",
        "c4fbd338d1665832bf51009e148cb0f8df0c6b0fa5638ab6ba8f194d504a18e7",
        "c9b0d9b20fd7eb9762dae958d94ad98e7023d5926e61c352f32d33811c301daf",
        "ca3005f54258bb2a171ab145794c7daf8ed8912db6ca412a829e6e5bddf9fe15",
        "cc23122fe14d9a0daf9aebaa8579b7fe4f3271462355d3930be48fb31c0fb25c",
        "cd68e69afb6d93ffc976a1113686d2ce01cda9afdb7f462034f783f2534d32d6",
        "d5ea1f712fc62702f2b57bf5a438575a93f224d2c091e6fa843fce849956ad2b",
        "d631b25a089fb4d999e749fe55ac0ef67597f8f849da2b622fbda6fc98a2132c",
        "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
        "dae8abf02b18f45bf66328aded10e76b7ba4f1b1dd99ee82ceedf0ccbbd6f5f8",
        "ddd7d6fd22c0e81b258693157c12413f5c6a1e034b40ca772998ea792c5c14b3",
        "ddf723ba0cc75408d1a3a8dc48f8302bfc25bd2cacf9374c28d861deea3a7184",
        "e00c3ad05e18901d30ebc2c9044f4b0756ae6922ff258d688292e8ead8d4a2d5",
        "e0a613a7c4cc6ee3c8100036b53fb8ca87ca2ee4617e3f4f65197cb3c3edecb7",
        "e7763b9107e45d9ff87c83d83744615e0480d9f455c97870366408dc748a71af",
        "e833e868f86dc0d2429dda4f74186c489764440cbc2535eea7d6e3aaa1df1962",
        "f04e86d4b251369c211c56914bac094f3f806dc4e6252f80b1d0865201082ebd",
        "f1215b6a2a1858c8932eb537e7302eeaf134f4efccb6a05b50ba5589276c6bec",
        "f54900a7df23becfa21d94c8c8eaae3b7303e5447368b5e7169b5f81c4837936",
        "f5c1f5ff66d27597ef414a22fee4c8cab9885cbec9a20fc39270cd05fc86a848",
        "f80978e442f7cd369a75f0f2ad2e9b2e8c7dd5791e66671fe6dc59156aad8ea8",
        "f8f34acf739debc9c742544d1fbb8e0fd041b80ee8cc61817ba7fcd1d1a8f54f",
        "f9fbf61da200db2dfd87a584f38e8536806bdeb5ee35749890c1e21a1e1094ed",
        "fce45609d96104c3446a2976fbf96dac04d4f81fae33cc6f14b89c1c83faff29",
    )
)


def is_published_ml_dsa_65_key(public_key: bytes) -> bool:
    """Whether an ML-DSA-65 public key derives from a seed this repository publishes."""
    return hashlib.sha256(public_key).hexdigest() in PUBLISHED_ML_DSA_65_KEY_SHA256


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
