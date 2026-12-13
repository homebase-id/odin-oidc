#!/usr/bin/env bash
# Points odin-core.ref at the sibling checkout's current commit (or the one given), after checking
# the solution still builds against it.
set -euo pipefail
cd "$(dirname "$0")/.."
core="${ODIN_CORE_DIR:-../odin-core}"
head="$(git -C "$core" rev-parse HEAD)"
sha="$(git -C "$core" rev-parse "${1:-HEAD}^{commit}")"
[ "$sha" = "$head" ] || { echo "check out $sha in $core first: the build checks what is checked out there" >&2; exit 1; }
dotnet build odin-oidc.sln --warnaserror -p:OdinCoreDir="$(realpath "$core")/" >/dev/null
echo "$sha" > odin-core.ref
echo "odin-core.ref -> $sha"
