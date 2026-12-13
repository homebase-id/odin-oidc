#!/usr/bin/env bash
# Points odin-core.ref at the sibling checkout's current commit (or the one given), after checking
# the app builds and its tests pass against it, as CI does.
set -euo pipefail
cd "$(dirname "$0")/.."
core="${ODIN_CORE_DIR:-../odin-core}"
head="$(git -C "$core" rev-parse HEAD)"
sha="$(git -C "$core" rev-parse "${1:-HEAD}^{commit}")"
[ "$sha" = "$head" ] || { echo "check out $sha in $core first: the build checks what is checked out there" >&2; exit 1; }
[ -z "$(git -C "$core" status --porcelain)" ] || { echo "commit or stash the changes in $core first" >&2; exit 1; }
dir="-p:OdinCoreDir=$(realpath "$core")/"
dotnet build tests/Odin.Oidc.Login.Tests -c Release --warnaserror "$dir" >/dev/null
dotnet test tests/Odin.Oidc.Login.Tests -c Release --no-build "$dir" >/dev/null
echo "$sha" > odin-core.ref
echo "odin-core.ref -> $sha"
