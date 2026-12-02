#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    printf 'Usage: %s TARGET OUTPUT\n' "$0" >&2
    exit 2
fi

case "$(uname -m):$1" in
    aarch64:aarch64-unknown-linux-musl|x86_64:x86_64-unknown-linux-musl) ;;
    *) printf 'Use a matching architecture for the Linux musl release build\n' >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
apk add --no-cache bash binutils build-base clang clang-dev cmake curl git \
    libstdc++-dev linux-headers llvm-libunwind-dev llvm-libunwind-static ninja perl pkgconf python3
git config --global --add safe.directory "$(pwd -P)"
export PYTHONPATH=scripts/src
exec python3 -m vole_scripts.release build-cli --target "$1" --output "$2"
