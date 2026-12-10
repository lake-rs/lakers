#!/bin/sh
set -eu
cd "$(dirname "$0")"

template=LakersShared/Extraction/ProofObligations.lean
config=.lake/comparator.json
challenge=LakersShared/Challenge.lean

mkdir -p .lake
sed '/^@\[spec\]$/d' "$template" > "$challenge"
awk '/^theorem( |$)/ { if (NF > 1) print $2; else want = 1; next } want && NF { print $1; want = 0 }' "$template" \
  | sed 's/^/lakers_shared./' \
  | jq -R . | jq -s '{
      challenge_module: "LakersShared.Challenge",
      solution_module: "LakersShared.Verification.ProofObligations",
      theorem_names: .,
      permitted_axioms: ["propext", "Quot.sound", "Classical.choice"]
    }' > "$config"

exec lake comparator --config="$config" "$@"
