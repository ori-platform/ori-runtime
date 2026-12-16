Runtime configuration documents produced by ori-cloud's issuance path
(`buildRuntimeConfig`, `deriveRuntimeConfigV2` at generation 1,
`signAndWriteRuntimeConfigV2`) for device `dev-1`, site `site-1`, signer
`ori-cloud-test`. They are signed with ori-specs' published
`provisioning_current` test keys, so a runtime refuses them as anchors; the
interop test admits them in-process, as the signing-corpus tests do.

- `s1-ed25519.*`: an ed25519 signature only (signature set S1).
- `s2-ed25519-ml-dsa-65.*`: ed25519 then ml-dsa-65 (signature set S2).
