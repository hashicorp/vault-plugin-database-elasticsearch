## Unreleased

BUG FIXES:

* Reuse Elasticsearch HTTP connection pools and release them during reconfiguration and shutdown to prevent connection and goroutine leaks.

## v0.21.1
### October 23, 2026

IMPROVEMENTS:
* Updated Go toolchain from 1.27.1 to 1.27.3
* Updated dependencies:
  * golang.org/x/crypto v0.57.0 => v0.58.0
  * golang.org/x/net v0.58.0 => v0.60.0
  * golang.org/x/sys v0.48.0 => v0.49.0
  * golang.org/x/text v0.42.0 => v0.43.0
  * golang.org/x/sync v0.23.0 => v0.24.0

## v0.21.0
### September 11, 2026

* chore: automated Go/dependency update via vault-plugin-release (#128)
* updated crypto to 0.54 to address secvuln (#127)

## v0.20.1
### March 20, 2026

IMPROVEMENTS:
* Updated dependencies (#124):
  * google.golang.org/genproto/googleapis/rpc v0.0.0-20250207221924-e9438ea467c6 => v0.0.0-20251202230838-ff82c1b0f217
  * github.com/hashicorp/vault/sdk v0.23.0 => v0.24.0
  * golang.org/x/text v0.31.0 => v0.32.0
  * golang.org/x/sys v0.38.0 => v0.40.0
  * golang.org/x/crypto v0.45.0 => v0.46.0
  * golang.org/x/net v0.47.0 => v0.48.0
  * go.opentelemetry.io/auto/sdk v1.1.0 => v1.2.1
  * go.opentelemetry.io/otel v1.35.0 => v1.40.0
  * go.opentelemetry.io/otel/metric v1.35.0 => v1.40.0
  * go.opentelemetry.io/otel/trace v1.35.0 => v1.40.0
  * google.golang.org/protobuf v1.36.5 => v1.36.10
  * github.com/go-logr/logr v1.4.2 => v1.4.3
  * google.golang.org/grpc v1.70.0 => v1.79.3

## v0.20.0
### March 16, 2026

IMPROVEMENTS:
* Updated dependencies (#119):
  * go 1.25.1 => 1.26.1
  * github.com/hashicorp/vault/sdk v0.19.0 => v0.23.0
  * golang.org/x/text v0.27.0 => v0.31.0
  * golang.org/x/sys v0.34.0 => v0.38.0
  * golang.org/x/crypto v0.40.0 => v0.45.0
  * golang.org/x/net v0.42.0 => v0.47.0

## v0.19.0
### October 2, 2025

* Bump go version to 1.25.1 (#111)
* Automated dependency upgrades (#103)
* [COMPLIANCE] Add Copyright and License Headers (#109)
* init changie (#108)
* Add backport assistant workflow (#106)
* Add backport assistant workflow (#105)
* [Compliance] - PR Template Changes Required (#104)

## v0.18.0
Improvements:
* Updated dependencies:
  * `github.com/hashicorp/vault/sdk` v0.13.0 -> v0.17.0
  * `github.com/stretchr/testify` v1.9.0 -> v1.10.0
  * `golang.org/x/net` v0.34.0 -> v0.38.0
  * `golang.org/x/crypto` v0.32.0 -> v0.36.0

## v0.17.0
Improvements:
* Updated dependencies:
  * 'golang.org/x/crypto' v0.26.0 => v0.32.0
  * `golang.org/x/net' v0.28.0 => v0.34.0
  * 'golang.org/x/sync' v0.8.0 => v0.10.0
  * `golang.org/x/sys' v0.24.0 => v0.29.0
  * `golang.org/x/text' v0.17.0 => v0.21.0


## v0.16.0
Improvements:
* Updated dependencies:
  * `github.com/hashicorp/vault/sdk` v0.12.0 -> v0.13.0
  * `github.com/hashicorp/go-retryablehttp` v0.7.6 -> v0.7.7
  * `golang.org/x/net` v0.23.0 -> v0.25.0
  * `golang.org/x/crypto` v0.21.0 -> v0.23.0
  * `golang.org/x/text` v0.16.0 -> v0.17.0
  * `golang.org/x/sys` v0.21.0 -> v0.24.0
  * `golang.org/x/sync` v0.7.0 -> v0.8.0
  * `github.com/docker/docker` v24.0.9 -> v25.0.6
  * `google.golang.org/grpc` v1.60.1 -> v1.65.0
  * `google.golang.org/protobuf` v1.33.0 -> v1.34.1
  * `github.com/opencontainers/runc` v1.1.12 -> v1.1.14

## v0.15.0
Improvements:
* Updated dependencies:
  * `github.com/hashicorp/vault/sdk` v0.11.0 -> v0.12.0
  * `github.com/hashicorp/go-retryablehttp` v0.7.5 -> v0.7.6
  * `github.com/stretchr/testify` v1.8.4 -> v1.9.0
  * `golang.org/x/net` v0.17.0 -> v0.23.0
  * `golang.org/x/crypto` v0.17.0 -> v0.21.0
  * `github.com/docker/docker` v24.0.7 -> v24.0.9

Improvements:
* Updated dependencies:
  * `github.com/hashicorp/vault/sdk` v0.10.2 -> v0.11.0
  * `google.golang.org/protobuf` v1.31.0 -> 1.33.0

## v0.14.0
Changes:
* Building with go 1.21.7

Improvements:
* Updated dependencies:
  * github.com/hashicorp/go-retryablehttp v0.7.4 -> v0.7.5
  * github.com/hashicorp/go-secure-stdlib/tlsutil v0.1.2 -> v0.1.3
  * github.com/hashicorp/vault/sdk v0.9.2 -> v0.10.2
  * golang.org/x/net v0.8.0 -> v0.17.0
  * golang.org/x/crypto v0.6.0 -> v0.17.0
  * github.com/opencontainers/runc v1.1.6 -> v1.1.12
  * github.com/docker/docker v24.0.5 -> v24.0.7
  * google.golang.org/grpc v1.57.0 -> v1.57.1

## v0.13.3
Improvements:
* Updated dependencies:
  * github.com/hashicorp/go-retryablehttp v0.7.2 -> v0.7.4
  * github.com/hashicorp/vault/sdk v0.9.0 -> v0.9.2
  * github.com/stretchr/testify v1.8.2 -> v1.8.4

## v0.13.2
* Dependency upgrades 

## v0.13.1
* No new features

## v0.13.0
* No new features

## v0.12.0
* No new features

## 0.11.1 (Aug 1, 2022)

Bug Fixes:
* Fix bug in boolean parsing for initialize [[GH-38](https://github.com/hashicorp/vault-plugin-database-elasticsearch/pull/38)]

## 0.11.0 (May 25th, 2022)

Improvements:
* Use the new `/_security` base API path instead of `/_xpack/security` when managing elasticsearch [[GH-37](https://github.com/hashicorp/vault-plugin-database-elasticsearch/pull/37)]
