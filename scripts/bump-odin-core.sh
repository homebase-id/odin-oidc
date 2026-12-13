#!/usr/bin/env bash
# Points odin-core.ref at the sibling checkout's current commit, after checking the app builds and its
# tests pass against it, as CI does. A sha or tag may be given as a check that it is the one checked out.
set -euo pipefail
cd "$(dirname "$0")/.."
core="${ODIN_CORE_DIR:-../odin-core}"
head="$(git -C "$core" rev-parse HEAD)"
sha="$(git -C "$core" rev-parse "${1:-HEAD}^{commit}")"
[ "$sha" = "$head" ] || { echo "check out $sha in $core first: the build checks what is checked out there" >&2; exit 1; }
[ -z "$(git -C "$core" status --porcelain)" ] || { echo "$core has changes, untracked files included: commit, stash -u or remove them first" >&2; exit 1; }
git -C "$core" branch -r --contains "$sha" | grep -q . || { echo "$sha is on no remote branch: CI and the Dockerfile clone from GitHub" >&2; exit 1; }
dir="-p:OdinCoreDir=$(realpath "$core")/"
dotnet build tests/Odin.Oidc.Login.Tests -c Release --warnaserror -v q "$dir"
dotnet test tests/Odin.Oidc.Login.Tests -c Release --no-build "$dir"
echo "$sha" > odin-core.ref
echo "odin-core.ref -> $sha"
