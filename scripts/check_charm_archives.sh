#!/usr/bin/env bash
# Copyright 2026 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

set -e -o pipefail

# Verify the contract of every packed charm archive against its descriptor.
#
# The comparison is deliberately contract-shaped, not a tree-wide byte
# comparison: the entry point is compared byte for byte because the
# override-prime step owns exactly that file, while the metadata and config
# sections are compared, after canonical rendering, against the descriptor
# itself. Charm libraries and the primed venv legitimately differ from the
# source tree and are not compared.

if ! command -v yq >/dev/null || ! command -v jq >/dev/null || ! command -v unzip >/dev/null; then
  echo "this check needs yq, jq, and unzip on the PATH" >&2
  exit 1
fi

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <topology> [topology ...]" >&2
  exit 1
fi

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT

die() {
  echo "FAIL: $*" >&2
  exit 1
}

# Compare one section of a packed archive member with one section of an
# expected file, rendered as key-sorted JSON so the key order that
# charmcraft regenerates does not matter. An optional detail clarifies the
# failure message.
#
# Both comparisons feed yq on stdin: CI installs yq as a strictly confined
# snap, which gets a private /tmp and cannot open files the host shell
# writes there, but a pipe from any host process is unrestricted.
json_section_equal() {
  local label="$1" member="$2" member_expr="$3"
  local expected_file="$4" expected_expr="$5" detail="${6:-}"
  unzip -p "$archive" "$member" | yq -o=json "$member_expr" | jq -S >"$tmp_dir/actual.json" ||
    die "$label: could not render $member_expr from the packed $member"
  cat "$expected_file" | yq -o=json "$expected_expr" | jq -S >"$tmp_dir/expected.json" ||
    die "$label: could not render $expected_expr from $expected_file"
  if ! diff "$tmp_dir/actual.json" "$tmp_dir/expected.json"; then
    die "$label mismatch$detail"
  fi
}

for topology in "$@"; do
  descriptor="$topology/charmcraft.yaml"
  [ -f "$descriptor" ] || die "no descriptor at $descriptor"

  archives=("$topology"/*.charm)
  [ -e "${archives[0]}" ] || die "no packed archives in $topology: run charmcraft pack first"

  for archive in "${archives[@]}"; do
    echo "== $archive"
    name=${archive##*/}
    name=${name%.charm}
    # File name: <metadata name>_<base>-<arch>, for example
    # controller_ubuntu@22.04-amd64.
    platform=${name#*_}
    base_arch=${platform#*@}
    base=${base_arch%-*}
    arch=${base_arch##*-}

    unzip -Z1 "$archive" >"$tmp_dir/files"

    # The entry point is exactly the file the override-prime step copies
    # into the payload: byte equality is the contract here.
    unzip -p "$archive" src/charm.py >"$tmp_dir/entry-point.py" ||
      die "$archive is missing src/charm.py"
    cmp -s "$tmp_dir/entry-point.py" "$topology/src/charm.py" ||
      die "$archive src/charm.py does not match $topology/src/charm.py"

    for module in controller_charm.py controlsocket.py unixsocket.py configchangesocket.py; do
      grep -qx "src/$module" "$tmp_dir/files" ||
        die "$archive is missing shared module src/$module"
    done
    for asset_dir in grafana_dashboards prometheus_alert_rules loki_alert_rules; do
      grep -q "^src/$asset_dir/." "$tmp_dir/files" ||
        die "$archive is missing asset directory src/$asset_dir/"
    done
    for section in name provides requires peers resources; do
      json_section_equal "metadata $section" metadata.yaml ".$section" \
        "$descriptor" ".$section" " (vs $descriptor)"
    done
    json_section_equal "config options" config.yaml ".options" \
      "$descriptor" ".config.options" " (vs $descriptor)"

    # Platform sanity: the manifest must agree with the file name. The
    # channel stays quoted, or YAML would read 22.04 as a float.
    cat >"$tmp_dir/manifest-expected.yaml" <<EOF
name: ubuntu
channel: '$base'
architectures: [$arch]
EOF
    json_section_equal "manifest" manifest.yaml ".bases[0]" \
      "$tmp_dir/manifest-expected.yaml" "." " (file name says $base/$arch)"

    # Build residue must not ship in the authored payload; the primed
    # venv's own compiled bytecode is normal.
    if grep -Eq "^src/.*(__pycache__|\.egg-info)" "$tmp_dir/files"; then
      die "$archive ships build residue in src/ (__pycache__ or egg-info)"
    fi

    echo "   contract verified"
  done
done
