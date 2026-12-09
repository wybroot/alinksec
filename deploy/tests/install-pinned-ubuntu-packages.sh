#!/bin/sh
set -eu

manifest=$1
arch=$(dpkg --print-architecture)
case "$arch" in
    amd64|arm64) ;;
    *) echo "Unsupported fixture architecture: $arch" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
set --
while read -r sha256 path; do
    file=${path##*/}
    case "$file" in
        *_"$arch".deb) ;;
        *) continue ;;
    esac
    curl --fail --silent --show-error --connect-timeout 10 --max-time 90 \
        --retry 2 --retry-max-time 150 --output "$work/$file" \
        "https://launchpadlibrarian.net/$path"
    printf '%s  %s\n' "$sha256" "$work/$file" | sha256sum --check
    chmod 644 "$work/$file"
    set -- "$@" "$work/$file"
done < "$manifest"

if [ "$#" -eq 0 ]; then
    echo "No pinned packages for $arch in $manifest" >&2
    exit 1
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades --no-install-recommends "$@"
