# StreamingFast Changelog

Changelog for the StreamingFast fork of [monad](https://github.com/category-labs/monad), the
Monad execution client with the block system call events the Firehose tracer reads. It tracks
only the fork's own releases (the `*-fh*` tags); upstream changes are covered by the
[upstream releases](https://github.com/category-labs/monad/releases).

## v0.17.1-fh3.1-3

* Fix the `monad-execution` Docker image workflow failing at `Setup Docker Buildx` with `unauthorized: incorrect username or password`: log in to Docker Hub before pulling the BuildKit image. No `v0.17.1-fh3.1-2` image was published. The binaries are unchanged.

## v0.17.1-fh3.1-2

* Fix `monad-execution` Docker image build for the v0.17 build layout: the fork's precompiled header list still included `<evmc/evmc.h>`, which upstream v0.17 no longer exposes to production targets, so no `v0.17.1-fh3.1` image was published. The binaries are unchanged.
* The Docker build now fails immediately when the compile step fails, instead of surfacing later as a missing `COPY` source, and retries `apt-get update` on Ubuntu mirror sync errors.

## v0.17.1-fh3.1

* Bumped to [v0.17.1](https://github.com/category-labs/monad/releases/tag/v0.17.1), skipping the unreleased `v0.16.6` and `v0.17.0`.
* Execution events now record the EIP-7702 authorization `y_parity` as a full byte instead of a bool (upstream [#2811](https://github.com/category-labs/monad/pull/2811)); `monad-exec-events` consumers must be rebuilt against this version.
* Includes the changes of the unreleased `v0.16.6-fh3.1` below: live execution requires a page-encoded database, see the [upgrade instructions](https://docs.monad.xyz/node-ops/upgrade-instructions/v0.16.6).
* Add `MONAD_NEXT_AMSTERDAM` to `ACTIVATIONS.md`. It is not scheduled on any network and does not change the shape of the Firehose block.
* The Firehose block model is unchanged, so the protocol part of the tag stays `fh3.1`.

## v0.16.6-fh3.1

* Bumped to [v0.16.6](https://github.com/category-labs/monad/releases/tag/v0.16.6).
* Add `ACTIVATIONS.md`, listing every Monad revision and its effect on the Firehose block.
* Live execution now requires a page-encoded database (`monad-mpt --upgrade` is removed upstream); see the [upgrade instructions](https://docs.monad.xyz/node-ops/upgrade-instructions/v0.16.6).
