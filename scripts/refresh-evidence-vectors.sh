#!/usr/bin/env bash
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
#
# Refresh the vendored ori-specs evidence vectors.
#
# The vectors are vendored rather than fetched at test time so the suite is
# hermetic and works offline, which is the same reason the firmware repository
# carries its own copies. The cost of vendoring is drift: upstream can change
# without anything here noticing. This script is how that is detected, and it
# reports rather than silently overwrites.
#
# The evidence sets move together — an envelope wraps a chain row, so a change
# to one is usually a change to both. The transport set does not: it belongs to
# a contract with its own version.
#
# Usage:
#   bash scripts/refresh-evidence-vectors.sh            # report drift only
#   ORI_VECTORS_APPLY=1 bash scripts/refresh-evidence-vectors.sh   # update
#
# ORI_SPECS_DIR points at a local ori-specs checkout; otherwise the public
# repository is cloned into a temporary directory.

set -euo pipefail
# A set with no vendored file yet must loop over nothing, not over its glob.
shopt -s nullglob

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPLY="${ORI_VECTORS_APPLY:-0}"
CLEANUP=""

# "<path in ori-specs>:<path in this repo>[:<contract version>[:<excluded file>]]"
#
# A vector directory in ori-specs can hold more than one version of its
# contract: a file named `<stem>-v<N>.json` belongs to version N, and a file
# with no version token belongs to the directory's original version and to
# every later version that has not replaced it. The third field names the
# version this runtime claims; the set then vendors, for each stem, the newest
# file at or below that version and nothing from a later one. A set with no
# third field claims the original version and vendors only untokened files.
SETS=(
  "evidence/vectors:tests/vectors/evidence:v3"
  "evidence-exchange/vectors:tests/vectors/evidence_exchange:v3"
  "runtime-evidence-anchor/vectors:tests/vectors/runtime_evidence_anchor:v2"
  # Receiver-state vectors are a separate set because the copy loop below is a
  # flat glob. They cover the rules a wire artifact cannot express -- the ones
  # a byte-level suite silently omits, and therefore the ones most worth
  # drift-checking.
  "evidence-exchange/vectors/receiver-state:tests/vectors/evidence_exchange_receiver_state:v3"
  # Transport rather than artifact: gateway-api fixes how an inbound artifact
  # travels, and versions independently of the evidence contracts. Vendored
  # here so the same drift check covers it, and pinned separately because it
  # has no reason to move when the evidence vectors do.
  "gateway-api/vectors:tests/vectors/gateway_api:v3"
  # The inbound carriage of evidence-exchange/v3: which answer the runtime
  # gives decides whether the courier retires an artifact. Only the
  # retirement corpus is the runtime's; the return-path and site-health
  # corpora are the courier's and travel with the directory.
  "gateway-evidence-carriage/vectors:tests/vectors/gateway_evidence_carriage:v1"
  # runtime-config-signing/v2's install negotiation, held to by
  # ori-config-install, and v1's float spelling, which v2 keeps: the canonical
  # payload spells a float as Python's repr does and a non-finite one as
  # json.dumps does; held to by the config signature canonicaliser.
  "runtime-config-signing/vectors:tests/vectors/runtime_config_signing:v2"
  # runtime-config-orchestration/v1's set transitions: the latch, freshness by
  # inventory generation and composition, held to by the configuration set.
  "runtime-config-orchestration/vectors:tests/vectors/runtime_config_orchestration:v1"
  # runtime-health/v5: v4's corpus, and v5's delta for the local members. The
  # snapshot adopts them block by block, and the consumer registry names which
  # rows are consumed. The runtime serves no marked remote projection yet, so
  # v5's projection corpus is excluded until it does.
  "runtime-health:tests/vectors/runtime_health:v5:projection-vectors-v5.json"
  # Commissioned safety binding: a separate contract again, and the only
  # vendored set whose vectors describe physical commissioning rather than
  # evidence carriage. It pins independently because it has no reason to move
  # when the evidence contracts do. The runtime does not run v3's firmware
  # proof attempts yet, so their corpus is excluded until it does.
  "commissioned-safety-binding:tests/vectors/commissioned_safety_binding:v3:proof-attempt-vectors-v3.json"
  # Safety profiles ship with the release and their corpus proves the loader,
  # activation, evaluation and lifecycle rules; the binding verifier reads the
  # profile set for its trip-point bound. Pinned on its own like the binding.
  # v2 keeps v1's corpora and adds orphan adoption, which the registry
  # implements. The lower-bound kind, its operating condition and the clear
  # band are not implemented yet, so their corpus is excluded until they are.
  "safety-profile/vectors:tests/vectors/safety_profile:v2:lower-bound-v2.json"
  # Sensor configuration is its own contract and changes independently of the
  # evidence sets. Its consumer is the loader, not the evidence subsystem, so
  # it needs an independent provenance pin as well.
  "sensor-configuration/vectors:tests/vectors/sensor_configuration:v2"
  # Ed25519 key admission is cited by every contract that admits a public key,
  # and both admissions here (Python and the Android runtime's Rust) are held
  # to its corpus. Pinned on its own: it moves with no other set.
  "ed25519-key-admission:tests/vectors/ed25519_key_admission:v1"
  # Ed25519 verification decides which signatures an admitted key accepts.
  # Both verifiers here, OpenSSL behind the Python admission and dalek's
  # verify behind the Android one, are held to its corpus.
  "ed25519-verification:tests/vectors/ed25519_verification:v1"
  # firmware-telemetry/v3: main implements v3 (v2.5.2 was v2's implementation).
  # The newest corpus at or below v3 is taken per stem, so the fault and
  # manifest corpora are v3's and the controller-profile, envelope and
  # reading-age corpora are v2's, which v3 reuses. This runtime holds local
  # controller profiles by digest, not by fetching or listing release assets,
  # so Publication vectors, which apply only to the latter receivers, are
  # excluded. Keep drift detection for every other corpus, including future
  # additions.
  "firmware-telemetry:tests/vectors/firmware_telemetry:v3:profile-publication-vectors-v2.json"
  # firmware-commands/v2 commands and runtime liveness at v 2, and v3's
  # signature-set corpus. The runtime signs these messages, so the corpora
  # hold its signer to the device's bytes. The v1 liveness corpus is pinned by
  # digest in tests/fixtures.
  "firmware-commands:tests/vectors/firmware_commands:v3"
  # operator-socket/v3: the Tier C reconciliation and the approver registry's
  # local operations. The runtime serves this socket, so both corpora are its
  # conformance fixtures.
  "operator-socket/vectors:tests/vectors/operator_socket:v3"
  # tier-c-approvers/v1: the registry's state model, driven through the real
  # store and operations.
  "tier-c-approvers/vectors:tests/vectors/tier_c_approvers:v1"
  # tier-c-approval/v1's admission corpus, held to by the real dispatcher: the
  # directory's untokened file, vendored at the original version.
  "tier-c-approval/vectors:tests/vectors/tier_c_approval"
  # tier-c-approval/v2's admission corpus: its closing of an open proposal at
  # a stop, its live settlement and its phone-ingress cases. Beside v1's, as
  # lan-app-api's are, because v2 restates none of v1's transitions.
  "tier-c-approval/vectors:tests/vectors/tier_c_approval_v2:v2"
  # runtime-posture/v1: the runtime authors and signs the record, so the
  # producer cases hold its bytes to the corpus.
  "runtime-posture/vectors:tests/vectors/runtime_posture:v1"
  # reasoning-authority/v1: tier selection, fallback, the normaliser and the
  # Tier C approval plan. The runtime makes every decision the corpus states,
  # so it is the runtime's conformance fixture.
  "reasoning-authority/vectors:tests/vectors/reasoning_authority:v1"
  # alert-delivery/v1: the runtime authors and signs every record, so the
  # producer cases hold its bytes, and its refusals, to the corpus.
  "alert-delivery/vectors:tests/vectors/alert_delivery:v3"
  # app-notice/v1: the runtime seals every notice's record and decides every
  # outcome on `app`, so the record and outcome cases are its conformance
  # fixtures. The store and cursor cases are the gateway's and the
  # application's and travel with the corpus.
  "app-notice/vectors:tests/vectors/app_notice:v1"
  # runtime-release-bundle/v3: the installers decide every load, install and
  # rollback case the corpus states, so it is their conformance fixture.
  "runtime-release-bundle:tests/vectors/runtime_release_bundle:v3"
  # runtime-config/v2: the provisioning document's closed schema, the
  # schema-load corpus and the document verdicts. The runtime's config loader
  # is the consumer, so the corpora are its conformance fixtures.
  "runtime-config/vectors:tests/vectors/runtime_config:v2"
  # runtime-config-signing/v2: the provisioning envelope's signature set,
  # selection and authority verdicts. Its corpus sits beside the contract,
  # so the directory's only JSON file is the set.
  "runtime-config-signing:tests/vectors/runtime_config_signing_v2:v2"
  # lan-app-api/v2: the relayed Tier C reply's pre-admission steps. The
  # runtime verifies the reply, so the corpus is its conformance fixture. Its
  # corpus sits beside the contract, so the directory's only JSON file is it.
  "lan-app-api:tests/vectors/lan_app_api:v2"
  # lan-app-api/v1's admission corpus, which v2 carries unchanged for
  # disclosure: the runtime answers the check, so its request and disclosure
  # cases are the runtime's conformance fixtures.
  "lan-app-api/vectors:tests/vectors/lan_app_api_admission"
  # device-policy/v4: the payload's form, signature set, recipient and version
  # floor. Every path that applies a policy decides it through the runtime's
  # verifier, so the corpus is that verifier's conformance fixture. Its corpus
  # sits beside the contract, so the directory's only JSON file is it.
  "device-policy:tests/vectors/device_policy:v4"
)

if [ -n "${ORI_SPECS_DIR:-}" ]; then
  SPECS="${ORI_SPECS_DIR}"
else
  SPECS="$(mktemp -d)"
  CLEANUP="${SPECS}"
  # Full history, blobs fetched on demand. --depth 1 makes ancestry
  # unanswerable, and ancestry is what the pin means.
  git clone --quiet --filter=blob:none \
    https://github.com/ori-platform/ori-specs.git "${SPECS}"
fi
trap '[ -n "${CLEANUP}" ] && rm -rf "${CLEANUP}"' EXIT

# Provenance is defined against ori-specs main, so main is what the pin is
# resolved and compared against -- never HEAD. A local checkout supplied
# through ORI_SPECS_DIR can be on any branch, and an unmerged one would
# otherwise let --apply vendor its vectors and pin its commit, which every
# later ancestry check would then accept.
MAIN_REF=""
for candidate in refs/remotes/origin/main refs/heads/main refs/heads/master; do
  if git -C "${SPECS}" rev-parse --verify --quiet "${candidate}" >/dev/null; then
    MAIN_REF="${candidate}"
    break
  fi
done
if [ -z "${MAIN_REF}" ]; then
  echo "no main branch found in ${SPECS}; cannot establish provenance" >&2
  exit 1
fi
COMMIT="$(git -C "${SPECS}" rev-parse "${MAIN_REF}")"

# Vectors are copied from the working tree, so the tree itself has to be main.
# Comparing the pin against main while copying bytes from somewhere else would
# record a provenance those files do not have.
if [ -n "${ORI_SPECS_DIR:-}" ]; then
  head_commit="$(git -C "${SPECS}" rev-parse HEAD)"
  if [ "${head_commit}" != "${COMMIT}" ]; then
    echo "ORI_SPECS_DIR is not on ${MAIN_REF}." >&2
    echo "  checkout is at ${head_commit}" >&2
    echo "  ${MAIN_REF} is at ${COMMIT}" >&2
    echo "Vectors are copied from the working tree, so vendoring from an" >&2
    echo "unmerged branch would pin a commit that is not on main." >&2
    exit 1
  fi
  # Refused, not warned. The vectors are copied from the working tree while the
  # manifest is pinned to the committed main SHA, so a dirty checkout writes a
  # pin that names a commit which did not produce the bytes beside it -- false
  # provenance without ever leaving main, and a second run over the same dirty
  # tree reports success. A warning cannot prevent that; only refusing can.
  #
  # The stronger form is to read the vectors from the resolved main commit
  # rather than from the working tree, which removes the class instead of
  # guarding it. That is a larger change than this rule needs.
  if [ -n "$(git -C "${SPECS}" status --porcelain 2>/dev/null)" ]; then
    echo "ORI_SPECS_DIR has uncommitted changes." >&2
    git -C "${SPECS}" status --porcelain 2>/dev/null | sed 's/^/  /' >&2
    echo "Vectors are copied from the working tree while the pin records the" >&2
    echo "committed ${MAIN_REF}, so a dirty checkout would record provenance" >&2
    echo "those bytes do not have. Commit or stash, or unset ORI_SPECS_DIR to" >&2
    echo "vendor from a fresh clone of main." >&2
    exit 1
  fi
fi
overall_drift=0
# Three failures with three remedies, and the summary must not report one as
# another: vendored bytes that differ from main, bytes that match main under a
# pin naming different bytes, and a pin this check cannot resolve at all. Only
# the first is a vector diff to review.
overall_content=0
overall_stale=0
overall_pin=0
overall_claim=0

write_manifest() {
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import hashlib, json, pathlib, sys
commit, source, dest, version = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]), sys.argv[4]
manifest = {
    "source_repository": "ori-platform/ori-specs",
    "source_path": source,
    "source_commit": commit,
}
if version:
    manifest["contract_version"] = version
manifest.update({
    "note": ("Vendored copies of the normative vectors. The runtime must produce and "
             "accept the bytes they describe, so they are its conformance fixtures. "
             "Digests detect a local edit; the source commit is the provenance trail."),
    "files": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
              for p in sorted(dest.glob("*.json")) if p.name != "MANIFEST.json"},
})
(dest / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
PY
}

# The files a claimed version owns, from the names on stdin: for each stem the
# newest `<stem>-v<N>.json` with N at or below the claimed version, or the
# untokened `<stem>.json` when no tokened file is at or below it. Nothing from
# a later version is vendored, so a directory that opens its next version does
# not change what this runtime claims until the claim is moved here.
SELECT_NAMES_PY='
import re, sys
claimed = int(sys.argv[1][1:]) if sys.argv[1] else 0
excluded = sys.argv[2]
token = re.compile(r"^(.*)-v([1-9][0-9]*)\.json$")
best = {}
for name in sys.stdin.read().split("\n"):
    if not name.endswith(".json") or name in ("MANIFEST.json", excluded):
        continue
    m = token.match(name)
    stem, version = (m.group(1), int(m.group(2))) if m else (name[:-5], 0)
    if not stem or version > claimed:
        continue
    if stem not in best or version > best[stem][0]:
        best[stem] = (version, name)
for _, name in sorted(best.values(), key=lambda pair: pair[1]):
    print(name)
'
select_names() {  # the names arrive on stdin, so the script cannot be a heredoc
  python3 -c "${SELECT_NAMES_PY}" "$1" "$2"
}

selected() {  # selected <name>: is this vendored name in the current selection
  case "${SELECTED}" in *"|$1|"*) return 0 ;; esac
  return 1
}

for entry in "${SETS[@]}"; do
  IFS=: read -r src_rel dest_rel version excluded <<< "${entry}"
  if [ -n "${version}" ] && ! [[ "${version}" =~ ^v[1-9][0-9]*$ ]]; then
    echo "SETS entry '${entry}': the claimed version must be 'v<N>' or absent" >&2
    exit 1
  fi
  SRC="${SPECS}/${src_rel}"
  DEST="${REPO}/${dest_rel}"
  label="${src_rel}"
  test -d "${SRC}" || { echo "no vectors at ${SRC}" >&2; exit 1; }
  mkdir -p "${DEST}"
  # "|a.json|b.json|", so `selected` is one substring match.
  SELECTED="|$(ls "${SRC}" | select_names "${version}" "${excluded}" | tr '\n' '|')"

  drift=0
  for file in "${SRC}"/*.json; do
    name="$(basename "${file}")"
    selected "${name}" || continue
    if [ ! -f "${DEST}/${name}" ]; then
      echo "NEW      ${label}/${name}"; drift=1; continue
    fi
    cmp -s "${file}" "${DEST}/${name}" || { echo "CHANGED  ${label}/${name}"; drift=1; }
  done
  for file in "${DEST}"/*.json; do
    name="$(basename "${file}")"
    [ "${name}" = "MANIFEST.json" ] && continue
    selected "${name}" || { echo "REMOVED  ${label}/${name}"; drift=1; }
  done

  # Contents matching is not the whole story. The manifest also records which
  # ori-specs commit the vectors came from, and that pin is the cross-repository
  # provenance trail. A squash merge rewrites the commit while leaving every
  # byte identical, so a contents-only check cannot tell a live pin from one
  # naming a commit that never landed — provenance pointing at nothing, which
  # is worse than no pin because it looks authoritative.
  #
  # What the pin asserts is "these bytes came from that commit", and that stays
  # true as main advances. So the test is reachability, not equality with the
  # tip. Requiring equality made every ori-specs merge stale every consumer,
  # including documentation-only merges that touched no vector, and a check
  # that fires when nothing relevant changed trains people to re-pin without
  # reading the diff.
  PINNED=""
  if [ -f "${DEST}/MANIFEST.json" ]; then
    PINNED="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_commit"])' \
      "${DEST}/MANIFEST.json" 2>/dev/null || echo "")"
  fi

  # The manifest records the version claimed here. A claim moved in SETS
  # selects the same bytes when the new version adds no file to this set, so
  # nothing above notices it; the manifest would go on recording the old one.
  claim_moved=0
  if [ -f "${DEST}/MANIFEST.json" ]; then
    MANIFEST_CLAIM="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("contract_version", ""))' \
      "${DEST}/MANIFEST.json" 2>/dev/null || echo "?")"
    if [ "${MANIFEST_CLAIM}" != "${version}" ]; then
      claim_moved=1
    fi
  fi

  # Before it can be resolved, a pin has to be the kind of thing that names one
  # commit and goes on naming it. A branch or tag resolves to whatever it points
  # at whenever the check runs, so it is never found stale and never identifies
  # a contract change; an abbreviation names a commit today and turns ambiguous
  # as history grows. Both pass an ancestry test while carrying no provenance.
  malformed_pin=0
  if [ -n "${PINNED}" ] && ! [[ "${PINNED}" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
    malformed_pin=1
  fi

  # A pin is live when the commit it names is an ancestor of main. An unknown
  # commit is not an ancestor, so a rewritten or never-merged SHA fails here.
  reachable=0
  if [ -n "${PINNED}" ] && [ "${malformed_pin}" -eq 0 ] && \
      git -C "${SPECS}" merge-base --is-ancestor \
      "${PINNED}" "${COMMIT}" 2>/dev/null; then
    reachable=1
  fi

  # Reachability answers "did that commit land?", never "did these bytes come
  # from it". A vendored file updated out of band -- hand-copied while a
  # contract change is still in review, say -- matches main while the manifest
  # still names the commit from before the bytes moved. Contents go on matching
  # on every later run, so that false provenance is reported as success
  # indefinitely, and a reader following the pin lands on the wrong diff.
  #
  # So the pin is compared against what it actually names, in both directions.
  # A file whose bytes differ there, one absent there, and one present there but
  # not here all mean the same thing: these are not that commit's bytes. Only
  # .json entries are compared, because only those are vendored -- a pinned path
  # can also hold prose and subdirectories.
  stale=0
  if [ "${drift}" -eq 0 ] && [ "${reachable}" -eq 1 ]; then
    # The same selection, applied to the pinned tree: a version the pinned
    # commit had not yet opened is simply absent there.
    PIN_SELECTED="|$(git -C "${SPECS}" ls-tree --name-only "${PINNED}:${label}" 2>/dev/null \
      | select_names "${version}" "${excluded}" | tr '\n' '|')"
    while IFS= read -r -d '' name; do
      case "${name}" in *.json) ;; *) continue ;; esac
      case "${PIN_SELECTED}" in *"|${name}|"*) ;; *) continue ;; esac
      if [ ! -f "${DEST}/${name}" ]; then
        echo "STALE PIN ${label}/${name}: at ${PINNED} but not vendored here"
        stale=1
        continue
      fi
      if ! git -C "${SPECS}" cat-file blob "${PINNED}:${label}/${name}" 2>/dev/null \
          | cmp -s - "${DEST}/${name}"; then
        echo "STALE PIN ${label}/${name}: these bytes are not the bytes at ${PINNED}"
        stale=1
      fi
    done < <(git -C "${SPECS}" ls-tree -z --name-only "${PINNED}:${label}" 2>/dev/null || true)

    for file in "${DEST}"/*.json; do
      name="$(basename "${file}")"
      [ "${name}" = "MANIFEST.json" ] && continue
      if ! git -C "${SPECS}" cat-file -e "${PINNED}:${label}/${name}" 2>/dev/null; then
        echo "STALE PIN ${label}/${name}: vendored here but not at ${PINNED}"
        stale=1
      fi
    done
  fi

  if [ "${drift}" -eq 0 ] && [ "${reachable}" -eq 1 ] && [ "${stale}" -eq 0 ] \
      && [ "${claim_moved}" -eq 0 ]; then
    if [ "${PINNED}" = "${COMMIT}" ]; then
      echo "${label}: vectors match ori-specs at ${COMMIT}"
    else
      echo "${label}: vectors match; pinned at ${PINNED} (an ancestor of ${COMMIT})"
    fi
    continue
  fi

  if [ "${APPLY}" != "1" ]; then
    if [ "${claim_moved}" -eq 1 ]; then
      echo "${label}: the manifest records the claim '${MANIFEST_CLAIM}', and this" >&2
      echo "  script claims '${version}'." >&2
    fi
    if [ "${drift}" -eq 0 ] && [ "${reachable}" -eq 0 ]; then
      if [ -z "${PINNED}" ]; then
        echo "${label}: contents match, but the manifest records no source" >&2
        echo "  commit, so nothing says where these bytes came from." >&2
      elif [ "${malformed_pin}" -eq 1 ]; then
        echo "${label}: contents match, but the manifest pins ${PINNED}," >&2
        echo "  which is not a full commit object name. A branch or tag resolves" >&2
        echo "  to whatever it points at when this runs, and an abbreviation" >&2
        echo "  becomes ambiguous as history grows; neither is provenance." >&2
      else
        echo "${label}: contents match, but the manifest pins ${PINNED}," >&2
        echo "  which is not an ancestor of ori-specs main at ${COMMIT}." >&2
        echo "  That commit never landed on main, so the pin names nothing." >&2
      fi
    fi
    # Which of the three this set failed for. Content drift comes first because
    # a set whose bytes are wrong needs its vector diff read whatever its pin
    # says, and applying rewrites the pin anyway. The remaining two both have
    # correct bytes, and differ in whether the pin resolves at all.
    if [ "${drift}" -eq 1 ]; then
      overall_content=1
    elif [ "${stale}" -eq 1 ]; then
      overall_stale=1
    elif [ "${reachable}" -eq 1 ]; then
      overall_claim=1
    else
      overall_pin=1
    fi
    overall_drift=1
    continue
  fi

  # Reconcile the whole set, not just additions and changes. Copying alone
  # would leave a vector upstream had deleted sitting in the destination,
  # where it would be re-recorded in the manifest and reported again forever.
  for file in "${DEST}"/*.json; do
    name="$(basename "${file}")"
    [ "${name}" = "MANIFEST.json" ] && continue
    selected "${name}" || { rm -f "${file}"; echo "deleted  ${label}/${name}"; }
  done
  for file in "${SRC}"/*.json; do
    name="$(basename "${file}")"
    selected "${name}" && cp "${file}" "${DEST}/${name}"
  done
  write_manifest "${COMMIT}" "${src_rel}" "${DEST}" "${version}"
  echo "${label}: updated to ${COMMIT}"
done

if [ "${overall_drift}" -ne 0 ]; then
  echo >&2
  if [ "${overall_content}" -ne 0 ]; then
    echo "Vendored vectors differ from ori-specs at ${COMMIT}." >&2
  fi
  if [ "${overall_stale}" -ne 0 ]; then
    echo "A manifest names a commit that does not carry the bytes vendored beside" >&2
    echo "it. The bytes are current; the provenance trail is not, so a reader" >&2
    echo "following the pin lands on a different contract change." >&2
  fi
  if [ "${overall_pin}" -ne 0 ]; then
    echo "A manifest does not name a commit this check can resolve on ori-specs" >&2
    echo "main. The bytes are current; nothing records where they came from." >&2
  fi
  if [ "${overall_claim}" -ne 0 ]; then
    echo "A manifest records a contract version other than the one this script" >&2
    echo "claims for its set. The bytes are current; the recorded claim is not." >&2
  fi
  if [ "${overall_content}" -ne 0 ]; then
    echo "Re-run with ORI_VECTORS_APPLY=1 to update, then review the diff:" >&2
    echo "  a vector change is a contract change, not a refresh." >&2
  else
    echo "Re-run with ORI_VECTORS_APPLY=1 to repair the manifest: the vendored" >&2
    echo "  bytes already match main, so only the pin moves." >&2
  fi
  exit 1
fi
