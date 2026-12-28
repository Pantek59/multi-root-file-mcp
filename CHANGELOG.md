# Changelog

## [1.1.3](https://github.com/Pantek59/multi-root-file-mcp/compare/v1.1.2...v1.1.3) (2026-12-28)


### Bug Fixes

* allow hostSuffix that contains the main origin (exempt it from subdomain routing) ([b6ef5a2](https://github.com/Pantek59/multi-root-file-mcp/commit/b6ef5a2a5725da2d7073d491b819ddc7c938c59a))

## [1.1.2](https://github.com/Pantek59/multi-root-file-mcp/compare/v1.1.1...v1.1.2) (2026-12-28)


### Bug Fixes

* correct it.each parameter order in hostSuffix validation tests ([35c0cf1](https://github.com/Pantek59/multi-root-file-mcp/commit/35c0cf17e969c24b947d6f22643fa13bfd6f8909))

## [1.1.1](https://github.com/Pantek59/multi-root-file-mcp/compare/v1.1.0...v1.1.1) (2026-12-28)


### Bug Fixes

* correct transcription slips in config error formatting and unit tests ([1ce21e8](https://github.com/Pantek59/multi-root-file-mcp/commit/1ce21e82dc4750b782b9351d664e286308cc1982))

# [1.1.0](https://github.com/Pantek59/multi-root-file-mcp/compare/v1.0.1...v1.1.0) (2026-12-28)


### Features

* per-root subdomain hosting (publicServing.hostSuffix) - part 1 of 2 ([11da00b](https://github.com/Pantek59/multi-root-file-mcp/commit/11da00b612957c731650ffc5f2ba4ca22952f98b))
* per-root subdomain hosting (publicServing.hostSuffix) - part 2 of 2 ([6e30f04](https://github.com/Pantek59/multi-root-file-mcp/commit/6e30f04664221448d625408e9c577fbd03ac26d3))

## [1.0.1](https://github.com/Pantek59/multi-root-file-mcp/compare/v1.0.0...v1.0.1) (2026-12-22)


### Bug Fixes

* export release outputs from the release tag for the docker job ([93c875b](https://github.com/Pantek59/multi-root-file-mcp/commit/93c875b3baea23176a1204457446db90eaac68e0))

# 1.0.0 (2026-12-22)


### Bug Fixes

* run release tooling on Node 22 (semantic-release 25 engine requirement) ([dd6192c](https://github.com/Pantek59/multi-root-file-mcp/commit/dd6192c1c250e5f699ca45b9e0b0a009f02a7411))


### Features

* add CI workflow and automated semantic-release with GHCR image publishing ([c675457](https://github.com/Pantek59/multi-root-file-mcp/commit/c675457ebf57891ccd4977e6c808f171a7deba53))
