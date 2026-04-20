#!/usr/bin/env bash

set -umeTE
set +f
set -o pipefail
export IFS=$'\n'

declare -- script_name="$(basename "${BASH_SOURCE[0]}")"
declare -- script_path="$(2>/dev/random 1>/dev/random cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
declare -- this_script_path="${script_path}/${script_name}"

on_exit() {
    set +x
}

on_ctrlc() {
    1>&2 echo -e "\x1b[1;38;2;253;67;83m\rAborted with Ctrl-C\x1b[0m"
    exit 130
}
trap on_exit exit
trap on_ctrlc hup
trap on_ctrlc int
trap on_ctrlc bus
trap on_ctrlc segv
trap on_ctrlc sys

declare -a argv=(${@})
declare -i argc=${#argv[@]}
declare -- target=""
declare -- name=""

1>&2 echo -e "\x1b[2J\x1b[3J\x1b[H"
declare -a targets=(
    "aarch64-apple-darwin"
    "aarch64-pc-windows-msvc"
    "aarch64-unknown-linux-gnu"
    "aarch64-unknown-linux-musl"
    "armv7-linux-androideabi"
    "armv7-unknown-linux-gnueabi"
    "armv7-unknown-linux-gnueabihf"
    "armv7-unknown-linux-musleabi"
    "armv7-unknown-linux-musleabihf"
    "armv7-unknown-linux-ohos"
    "armv7a-none-eabi"
    "armv7r-none-eabi"
    "armv7r-none-eabihf"
    "x86_64-apple-darwin"
    "x86_64-pc-windows-msvc"
    "x86_64-unknown-linux-gnu"
    "x86_64-unknown-linux-musl"
)
for name in ${targets[@]}; do
    rustup target add "${name}"
done
