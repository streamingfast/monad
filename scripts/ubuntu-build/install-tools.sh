#!/bin/bash

source "$(dirname "$0")/toolchain.env"

packages=(
  apt-utils
  ca-certificates
  ccache
  clang-${LLVM_VERSION}
  clang-tools-${LLVM_VERSION}
  clang-tidy-${LLVM_VERSION}
  cmake
  curl
  dialog
  g++-${GCC_VERSION}
  gcc-${GCC_VERSION}
  gdb
  git
  gnupg
  libclang-common-${LLVM_VERSION}-dev
  libclang-rt-${LLVM_VERSION}-dev
  llvm-${LLVM_VERSION}-dev
  make
  mold
  ninja-build
  pkg-config
  python-is-python3
  python3-pytest
  ripgrep
  software-properties-common
  valgrind
  wget
)

apt-get install -y --no-install-recommends "${packages[@]}"

# Install sccache (supports GitHub Actions cache backend for persistent
# compilation caching across CI runs on ephemeral runners).
# v0.10.0+ required for ghac v2 (GitHub Actions Cache API v2) support.
SCCACHE_VERSION=0.16.0
curl -fsSL "https://github.com/mozilla/sccache/releases/download/v${SCCACHE_VERSION}/sccache-v${SCCACHE_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
  | tar xz -C /usr/local/bin --strip-components=1 "sccache-v${SCCACHE_VERSION}-x86_64-unknown-linux-musl/sccache"
