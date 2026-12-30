FROM docker.io/library/rust:1-alpine AS toolchain
RUN apk add --no-cache bash binutils build-base clang clang-dev cmake curl git \
    libstdc++-dev linux-headers llvm-libunwind-dev llvm-libunwind-static ninja perl pkgconf python3

FROM toolchain AS build
WORKDIR /workspace
COPY . .
ENV PYTHONPATH=scripts/src
ARG RUST_TARGET
ARG VOLE_RELEASE_TAG
RUN python3 -m vole_scripts.release build-cli --target "$RUST_TARGET" --output dist/release

FROM scratch
COPY --from=build /workspace/dist/release/ /
