# syntax=docker/dockerfile:1-labs

FROM ubuntu:26.04 AS base

# Optional mirror to use instead of the default Ubuntu archive.
ARG UBUNTU_MIRROR
RUN if [ -n "${UBUNTU_MIRROR}" ]; then \
        sed -Ei "s,http://(archive|security)\.ubuntu\.com/ubuntu/?,${UBUNTU_MIRROR},g" \
            /etc/apt/sources.list.d/ubuntu.sources; \
    fi

COPY scripts/ubuntu-build/ /opt

RUN apt-get -o Acquire::Retries=3 update && \
    apt-get upgrade -y && \
    /opt/install-boost.sh && \
    /opt/install-tools.sh && \
    /opt/install-deps.sh && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && \
    rm -rf /opt

FROM base AS base_rust

ARG GCC_VERSION
ENV CC=gcc-${GCC_VERSION} CXX=g++-${GCC_VERSION}

RUN apt-get -o Acquire::Retries=3 update && \
    apt-get install -y gcc rustup && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && \
    rm -rf /opt

RUN rustup toolchain install 1.91.1 --profile minimal --component clippy
RUN rustup toolchain install nightly-2025-12-09 --profile minimal --component rustfmt
RUN RUSTFLAGS="-C linker=${CC}" cargo install cargo-shear@1.9.1

FROM base AS base_vm_test

RUN apt-get -o Acquire::Retries=3 update && \
    apt-get install -y opam && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && \
    rm -rf /opt

COPY scripts/ubuntu-build/install-ocaml.sh third_party/monad-execution-specs/monad-spec.opam /tmp/ocaml/
RUN /tmp/ocaml/install-ocaml.sh /tmp/ocaml && rm -rf /tmp/ocaml

# Spec test fixture tarballs for test/ethereum_test, fetched in their own
# stage so the layers are cached (keyed on the checksums) and CI does not
# depend on GitHub release downloads succeeding on every run. Keep the URLs
# and checksums in sync with test/ethereum_test/CMakeLists.txt.
FROM scratch AS test_fixtures

ADD --checksum=sha256:3e2b02d49fe903eda4fd8caca5cbf0d139c470e97e1de9a85299b1b034f97099 \
    https://github.com/ethereum/execution-spec-tests/releases/download/v5.4.0/fixtures_develop.tar.gz \
    /fixtures/
ADD --checksum=sha256:a19da286fec086ecd82ce06057e0afa3219d4f28bc1e07a3adffad2e1bd4757e \
    https://github.com/monad-developers/execution-specs/releases/download/tests-monad@v1.3.0/fixtures_monad.tar.gz \
    /fixtures/

FROM base AS build

COPY --from=test_fixtures /fixtures /fixtures
ENV MONAD_TEST_FIXTURES_DIR=/fixtures

COPY . src

ARG CC
ARG CXX
ARG CMAKE_BUILD_TYPE
ARG TOOLCHAIN
ARG GIT_COMMIT_HASH

ENV GIT_COMMIT_HASH=$GIT_COMMIT_HASH

RUN cd src && CC=${CC:?} CXX=${CXX:?} CMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE:?} CMAKE_TOOLCHAIN_FILE=category/core/toolchains/${TOOLCHAIN:?}.cmake ./scripts/configure.sh

# Clean up to save disk space before the heavy build
RUN apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# Build with sccache using the GitHub Actions cache backend (ghac v2).
# On a warm cache only changed translation units recompile.
#
# Three variables are all required, and each fails differently if missing:
#
#   ACTIONS_RESULTS_URL       GitHub retired the v1 cache service that
#                             ACTIONS_CACHE_URL points at; it now 404s.
#   ACTIONS_CACHE_SERVICE_V2  sccache's opendal ghac backend selects v1 vs v2
#                             solely on this being non-empty. Without it, it
#                             speaks v1 at the v2 URL: reads degrade to clean
#                             misses, but every write fails.
#   ACTIONS_RUNTIME_TOKEN     auth for both.
#
# sccache treats an unusable cache as a warning, not an error, so a broken
# cache yields a green build that silently recompiles everything. Assert on
# the stats instead of trusting the exit code.
#
# A few write errors are normal: parallel ninja jobs race to store the same
# object and lose with a 409, and the service rate-limits under concurrent
# upload. Total backend failure looks different -- writes fail for nearly
# every miss (639 errors / 639 compiles when ACTIONS_CACHE_SERVICE_V2 was
# unset). Fail on that shape, not on any error at all.
RUN --mount=type=secret,id=actions_results_url \
    --mount=type=secret,id=actions_runtime_token \
    --mount=type=secret,id=actions_cache_service_v2 \
    cd src && \
    if [ -s /run/secrets/actions_results_url ] && [ -s /run/secrets/actions_runtime_token ]; then \
      export SCCACHE_GHA_ENABLED=true; \
      export ACTIONS_RESULTS_URL=$(cat /run/secrets/actions_results_url); \
      export ACTIONS_RUNTIME_TOKEN=$(cat /run/secrets/actions_runtime_token); \
      export ACTIONS_CACHE_SERVICE_V2=$(cat /run/secrets/actions_cache_service_v2); \
      sccache --start-server; \
      ./scripts/build.sh || exit 1; \
      sccache --show-stats; \
      sccache --show-stats | awk '\
        /^Cache misses/ && !m { m = $NF } \
        /^Cache write errors/ { e = $NF } \
        END { \
          if (m > 0 && e > m / 2) { \
            print "ERROR: sccache failed " e " of " m " cache writes; the GHA cache backend is not working."; \
            exit 1; \
          } \
          print "sccache: " e " write errors across " m " misses (tolerated)."; \
        }'; \
    else \
      echo "No Actions cache credentials; building without sccache."; \
      cmake -B build -DCMAKE_C_COMPILER_LAUNCHER= -DCMAKE_CXX_COMPILER_LAUNCHER=; \
      ./scripts/build.sh; \
    fi

# Tests are a leaf stage: the `runner` image copies binaries from `build` and
# never pulls this in, so publishing does not pay for the (~30 min) suite that
# the Docker workflow's build_and_test matrix already runs.
FROM build AS build_and_test

ARG CC
ARG CXX
ARG CMAKE_BUILD_TYPE

# security=insecure for tests which use io_uring
RUN --security=insecure cd src && CC=${CC:?} CXX=${CXX:?} CMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE:?} ./scripts/test.sh

FROM base_vm_test AS build_and_test_vm

COPY . src

ARG CC
ARG CXX
ARG CMAKE_BUILD_TYPE
ARG TOOLCHAIN

RUN cd src && CC=${CC:?} CXX=${CXX:?} CMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE:?} CMAKE_TOOLCHAIN_FILE=category/core/toolchains/${TOOLCHAIN:?}.cmake ./scripts/configure.sh
RUN cd src && cmake build -DMONAD_COMPILER_TESTING=On -DMONAD_COMPILER_BENCHMARKS=On

RUN --mount=type=secret,id=actions_results_url \
    --mount=type=secret,id=actions_runtime_token \
    --mount=type=secret,id=actions_cache_service_v2 \
    cd src && \
    if [ -s /run/secrets/actions_results_url ] && [ -s /run/secrets/actions_runtime_token ]; then \
      export SCCACHE_GHA_ENABLED=true; \
      export ACTIONS_RESULTS_URL=$(cat /run/secrets/actions_results_url); \
      export ACTIONS_RUNTIME_TOKEN=$(cat /run/secrets/actions_runtime_token); \
      export ACTIONS_CACHE_SERVICE_V2=$(cat /run/secrets/actions_cache_service_v2); \
      sccache --start-server; \
    else \
      echo "No Actions cache credentials; building without sccache."; \
      cmake -B build -DCMAKE_C_COMPILER_LAUNCHER= -DCMAKE_CXX_COMPILER_LAUNCHER=; \
    fi && \
    ./scripts/vm/build-tests.sh && \
    cmake --build build -t execution-benchmarks vm-micro-benchmarks compile-benchmarks mce && \
    { sccache --show-stats || true; }
RUN cd src && ./scripts/vm/test.sh

FROM base_rust AS build_and_test_rust

COPY . src

ENV TRIEDB_TARGET="triedb_driver"

RUN cd src/rust && cargo update --workspace --locked
RUN cd src/rust && cargo +nightly-2025-12-09 fmt --all --check
RUN --mount=type=secret,id=actions_results_url \
    --mount=type=secret,id=actions_runtime_token \
    --mount=type=secret,id=actions_cache_service_v2 \
    cd src/rust && \
    SCCACHE_LAUNCHER="" && \
    if [ -s /run/secrets/actions_results_url ] && [ -s /run/secrets/actions_runtime_token ]; then \
      export SCCACHE_GHA_ENABLED=true; \
      export ACTIONS_RESULTS_URL=$(cat /run/secrets/actions_results_url); \
      export ACTIONS_RUNTIME_TOKEN=$(cat /run/secrets/actions_runtime_token); \
      export ACTIONS_CACHE_SERVICE_V2=$(cat /run/secrets/actions_cache_service_v2); \
      sccache --start-server; \
      export RUSTC_WRAPPER=sccache; \
      SCCACHE_LAUNCHER=sccache; \
    else \
      echo "No Actions cache credentials; building without sccache."; \
    fi && \
    CC=${CC:?} CXX=${CXX:?} CFLAGS="-march=haswell" CXXFLAGS="-march=haswell" ASMFLAGS="-march=haswell" RUSTFLAGS="-C linker=${CC:?}" \
    CMAKE_C_COMPILER_LAUNCHER=$SCCACHE_LAUNCHER CMAKE_CXX_COMPILER_LAUNCHER=$SCCACHE_LAUNCHER \
    cargo build --release --all-targets --all-features
RUN --mount=type=secret,id=actions_results_url \
    --mount=type=secret,id=actions_runtime_token \
    --mount=type=secret,id=actions_cache_service_v2 \
    cd src/rust && \
    SCCACHE_LAUNCHER="" && \
    if [ -s /run/secrets/actions_results_url ] && [ -s /run/secrets/actions_runtime_token ]; then \
      export SCCACHE_GHA_ENABLED=true; \
      export ACTIONS_RESULTS_URL=$(cat /run/secrets/actions_results_url); \
      export ACTIONS_RUNTIME_TOKEN=$(cat /run/secrets/actions_runtime_token); \
      export ACTIONS_CACHE_SERVICE_V2=$(cat /run/secrets/actions_cache_service_v2); \
      sccache --start-server; \
      export RUSTC_WRAPPER=sccache; \
      SCCACHE_LAUNCHER=sccache; \
    else \
      echo "No Actions cache credentials; building without sccache."; \
    fi && \
    CC=${CC:?} CXX=${CXX:?} CFLAGS="-march=haswell" CXXFLAGS="-march=haswell" ASMFLAGS="-march=haswell" RUSTFLAGS="-C linker=${CC:?}" \
    CMAKE_C_COMPILER_LAUNCHER=$SCCACHE_LAUNCHER CMAKE_CXX_COMPILER_LAUNCHER=$SCCACHE_LAUNCHER \
    cargo test  --release --all-targets --all-features

FROM base_vm_test AS code_quality

ARG LLVM_VERSION
ENV CC=clang-${LLVM_VERSION} CXX=clang++-${LLVM_VERSION}

COPY . src

RUN cd src && CMAKE_TOOLCHAIN_FILE=category/core/toolchains/gcc-avx2.cmake cmake -S . -B build  \
  -DCMAKE_BUILD_TYPE=Debug             \
  -DCMAKE_C_COMPILER=$CC               \
  -DCMAKE_CXX_COMPILER=$CXX            \
  -DUTILS_CLANG_TIDY_AUTO_CONST=On     \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=TRUE \
  -DMONAD_COMPILER_BENCHMARKS=On       \
  -DMONAD_COMPILER_TESTING=On          \
  -DMONAD_COMPILER_STATS=On            \
  -DMONAD_COMPILER_HOT_PATH_STATS=On

RUN cd src && cmake --build build -t ConstCorrectnessChecks
RUN cd src && ./scripts/check-clang-tidy.sh

FROM base_rust AS code_quality_rust

COPY . src

RUN cd src/rust && cargo shear
RUN cd src/rust && cargo clippy --all-targets --all-features -- \
    -D clippy::suspicious \
    -D clippy::style \
    -D clippy::clone_on_copy \
    -D clippy::redundant_clone \
    -D clippy::iter_kv_map \
    -D clippy::iter_nth \
    -D clippy::unnecessary_cast \
    -D clippy::filter_next \
    -D clippy::needless_lifetimes \
    -D clippy::useless_conversion \
    -D clippy::useless_vec \
    -D clippy::needless_question_mark \
    -D clippy::bool_comparison \
    -D unused_imports \
    -D unused_parens \
    -D deprecated \
    -A clippy::type_complexity \
    -A clippy::int_plus_one \
    -A clippy::uninlined-format-args \
    -A clippy::enum-variant-names \
    -A clippy::mutable_key_type \
    -A clippy::large_enum_variant \
    -A clippy::doc-overindented-list-items
RUN cd src/rust && cargo check --all-targets --all-features
RUN cd src/rust && cargo doc --all-features --no-deps
RUN cd src/rust && cargo test --release --doc --all-features

# nixos/nix:2.35.1 — pinned by digest; keep the tag in this comment in sync
FROM nixos/nix@sha256:377d4887aca98f0dfa12971c1ea6d6a625a435d8b610d4c95a436843da6fbfd1 AS riscv_toolchain_nix

COPY nix /nix-src

# Garbage-collect the build-time closure (GCC sources, stdenv, the stage-1
# compiler) in the same RUN: a later RUN cannot reclaim it, because the bytes
# are already committed to this layer. This takes the store from ~3.6 GB to
# roughly the runtime closure. --out-link registers a GC root so the
# toolchain survives; nix's own paths are rooted by the default profile.
#
# The store path is read back from that symlink rather than from
# --print-out-paths, which prints one line per derivation output and would
# leave /toolchain-path unusable if the toolchain ever grew a second output.
RUN nix --extra-experimental-features "nix-command flakes" \
        build /nix-src#toolchainEnv --out-link /toolchain && \
    readlink -f /toolchain > /toolchain-path && \
    nix-collect-garbage > /dev/null

FROM base AS base_riscv_toolchain

# The toolchain sits at a hash-named store path that moves whenever the pin
# does, so resolve it into a stable /riscv symlink here rather than baking
# the path into this file. The absolute symlink targets inside the store
# resolve because the store is copied to the same absolute location.
COPY --from=riscv_toolchain_nix /nix/store /nix/store
COPY --from=riscv_toolchain_nix /toolchain-path /tmp/toolchain-path
RUN ln -s "$(cat /tmp/toolchain-path)" /riscv && rm /tmp/toolchain-path

ARG GCC_VERSION
COPY scripts/ubuntu-build/check-riscv-gcc.sh /tmp/check-riscv-gcc.sh
RUN CC=gcc-${GCC_VERSION} /tmp/check-riscv-gcc.sh && rm /tmp/check-riscv-gcc.sh

ENV PATH="/riscv/bin:${PATH}"

WORKDIR /

FROM base_riscv_toolchain AS build_zk

COPY . src

RUN cd src && cmake -B build-zkvm -S zkvm/guest \
    -DCMAKE_TOOLCHAIN_FILE=/src/category/core/toolchains/riscv64-elf.cmake \
    -DRISCV_TOOLCHAIN_DIR=/riscv \
    -DMONAD_ZKVM_GUEST_TARGET=zisk \
    -DCMAKE_BUILD_TYPE=Release
RUN cd src && cmake --build build-zkvm --target monad-zkvm-guest-zisk --parallel

FROM base_vm_test AS vm_fuzz

ARG LLVM_VERSION
ENV CC=clang-${LLVM_VERSION} CXX=clang++-${LLVM_VERSION}

COPY . src

RUN cd src && CMAKE_TOOLCHAIN_FILE=category/core/toolchains/gcc-avx2.cmake cmake -S . -B build \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DMONAD_COMPILER_TESTING=On \
  -DCMAKE_C_COMPILER=$CC \
  -DCMAKE_CXX_COMPILER=$CXX \
  -DCMAKE_C_COMPILER_LAUNCHER=sccache \
  -DCMAKE_CXX_COMPILER_LAUNCHER=sccache

RUN --mount=type=secret,id=actions_results_url \
    --mount=type=secret,id=actions_runtime_token \
    --mount=type=secret,id=actions_cache_service_v2 \
    cd src && \
    if [ -s /run/secrets/actions_results_url ] && [ -s /run/secrets/actions_runtime_token ]; then \
      export SCCACHE_GHA_ENABLED=true; \
      export ACTIONS_RESULTS_URL=$(cat /run/secrets/actions_results_url); \
      export ACTIONS_RUNTIME_TOKEN=$(cat /run/secrets/actions_runtime_token); \
      export ACTIONS_CACHE_SERVICE_V2=$(cat /run/secrets/actions_cache_service_v2); \
      sccache --start-server; \
    else \
      echo "No Actions cache credentials; building without sccache."; \
      cmake -B build -DCMAKE_C_COMPILER_LAUNCHER= -DCMAKE_CXX_COMPILER_LAUNCHER=; \
    fi && \
    cmake --build build -t monad-compiler-fuzzer && \
    { sccache --show-stats || true; }
ARG FUZZER_BASE_SEED
ARG FUZZER_SECONDS
RUN cd src && ./scripts/vm/fuzz.sh -c 26 -i 5 -s "${FUZZER_BASE_SEED:-143}" -t "${FUZZER_SECONDS:-420}"

FROM base AS runner
COPY --from=build /src/build/category/mpt/monad-mpt /usr/local/bin/
COPY --from=build /src/build/cmd/monad-cli /usr/local/bin/
COPY --from=build /src/build/cmd/monad /usr/local/bin/
