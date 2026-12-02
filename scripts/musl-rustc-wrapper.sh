#!/bin/sh
set -eu

# Cargo compiles host artifacts without --target. Bindgen runs in those
# artifacts and needs dlopen even when the target CLI is fully static.
implicit_target=1
for argument do
    case "$argument" in
        --target|--target=*) implicit_target=0; break ;;
    esac
done
if [ "$implicit_target" -eq 1 ]; then
    set -- "$@" -C target-feature=-crt-static
fi
if [ -n "${VOLE_MUSL_RUSTC_WRAPPER:-}" ]; then
    set -- "$VOLE_MUSL_RUSTC_WRAPPER" "$@"
fi
exec "$@"
