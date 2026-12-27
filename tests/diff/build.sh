#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
target_dir="${CARGO_TARGET_DIR:-$PWD/target}"
mkdir -p -- "$target_dir"
target_dir="$(cd -- "$target_dir" && pwd -P)"
bin="${SHIT_DIFF_BIN_DIR:-$target_dir/release}"
target="${SHIT_DIFF_MUSL_TARGET:-$(uname -m)-unknown-linux-musl}"

case "${1:-all}" in
    all|native)
        cargo build --locked --release -p shit -p shitd -p shit-helper -p shit-preload-shim -p shit-mutator
        mkdir -p -- "$bin"
        if [[ ! "$bin" -ef "$target_dir/release" ]]; then
            for file in shit shitd shit-helper shit-mutator shit-tree libshit_preload_shim.so; do
                install -m 0755 "$target_dir/release/$file" "$bin/$file"
            done
        fi
        # The one program that may be given cap_dac_read_search, for trees a
        # command leaves unreadable to their owner. Nobody else may run it.
        if [[ "$bin" -ef "$target_dir/release" ]]; then
            chmod 0700 "$bin/shit-tree-dac"
        else
            install -m 0700 "$target_dir/release/shit-tree-dac" "$bin/shit-tree-dac"
        fi
        ;;
    static) ;;
    *) echo "usage: $0 [all|native|static]" >&2; exit 2 ;;
esac

if [[ "${1:-all}" != native ]]; then
    cargo build --locked --release --target "$target" -p shit-mutator --bin shit-mutator
    mkdir -p -- "$bin"
    install -m 0755 "$target_dir/$target/release/shit-mutator" "$bin/shit-mutator-static"
fi
