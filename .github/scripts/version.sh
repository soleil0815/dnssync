#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Paketversion bestimmen. Synology verlangt die Form 1.2.3-0004.
#   Release v1.2.3-0004 → 1.2.3-0004
#   Release v1.2.3      → 1.2.3-0001
#   Release v1.2        → 1.2.0-0001
#   sonst Probeversion  → 0.0.0-<Laufnummer>
set -eu
if [ "${EVENT:-}" = "release" ]; then
    v=${TAG#v}
    if printf '%s\n' "$v" | grep -Eq '^[0-9]+\.[0-9]+$'; then
        v="$v.0"
    fi
    if printf '%s\n' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
        v="$v-0001"
    fi
    if ! printf '%s\n' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-[0-9]{4}$'; then
        echo "Tag '$TAG' passt nicht. Erlaubt: v1.2, v1.2.3 oder v1.2.3-0004" >&2
        exit 1
    fi
else
    v=$(printf '0.0.0-%04d' "$(( ${RUN:-1} % 10000 ))")
fi
echo "version=$v"
