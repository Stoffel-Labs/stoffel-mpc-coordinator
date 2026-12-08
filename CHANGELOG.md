# Changelog

## Unreleased

Additive: existing registrations, RPC methods, wire formats and trait implementations are
unchanged, and every execution registered as before is `AdmissionPolicy::PreRegistered`.

### Added

- Added open client admission for native mTLS clients: `AdmissionPolicy` (`PreRegistered`, `Open`), `OpenExecutionRegistration` and `ClientSlotSpec`, registered in-process with `CoordinatorRPCServerSharedBase::register_open_execution` or by an MPC party with the `register_open_execution` RPC method, and inspected with `admission_policy`. A client that is not an MPC party binds a free slot of an open execution, first come, first served, with the new `associate_client` RPC method until input collection begins; `InputCollection` (or `MPCExecution` without inputs) waits until every slot is bound, and binding the last slot releases a transition the parties already proposed.
- Added the `CoordinatorAdmissionRPC` trait (`associate_client`, and the party-only `register_open_execution` and `get_client_admissions`, the latter served once every slot is bound), its error codes `CoordinatorAdmissionRPCError`, and `OffChainCoordinatorClient::associate_client`, `register_open_execution` and `get_client_admissions`. `CoordinatorRPCServerConnectionBase` and `tests::fake_coord::CoordinatorConnection` serve it; other connection types opt in by merging it.
- Added open admission for browser clients: the `browser_bind_open_identity` method, on the coordinator's and the MPC nodes' browser listeners, makes a browser's session ECDSA key its identity, with no passkey or registration, and on the coordinator binds it to a slot of an open execution through `associate_client`. Browser and native clients can fill the slots of one open execution in any mix.
- Added `run-coord --admission pre-registered|open` (default `pre-registered`). `open` requires `--one-off` and `--program`, takes the client slots from the program manifest, and refuses `--client-bindings`, `--output-clients` and `--n-inputs`.

### Changed

- `browser_bind_webauthn_identity` refuses open executions, which name no identity to resolve a passkey against; browsers join them with `browser_bind_open_identity`.

### Fixed

- Enforce off-chain execution phases and output frame validation, and bound the
  coordinator's execution state and browser authentication state.

## 0.2.1 - 2026-11-02

### Added

- Added an optional browser-client listener served over server-authenticated TLS, with per-request P-256 signatures, timestamp/nonce replay protection, and WebAuthn-based binding of ephemeral browser keys to registered client identities (`browser_rpc`, `OffChainCoordinatorServer::start_coord_with_browser_tls`).
- Added `run-coord` flags `--browser-addr`, `--browser-port`, `--browser-tls-cert-chain`, `--browser-tls-key`, `--webauthn-rp-id`, `--client-cert-dir`, and `--client-credential-id-dir`.
- Added the `request_shutdown` RPC method and `run-coord --one-off-shutdown-grace-secs`.

### Changed

- One-off coordinators now exit only when the designated party calls `request_shutdown` after the execution reached `ProgramFinished`, then wait a bounded grace period for the remaining parties to acknowledge, instead of shutting down on the round transition itself.
- Updated the MPC protocol dependency to stoffelcrypto 0.1.2, pinning interprocess 2.4.5 and tokio 1.46.1 to keep the on-chain IPC transport compatible.
- Exact-pinned the Stoffel registry dependencies (stoffelcrypto =0.1.2, stoffelnet =0.1.1, stoffel-vm-types =0.1.1) so future compatible releases cannot flow into coordinator builds.

### Fixed

- Fixed clients participating in multiple executions, and prevented a client from logging in again after it has submitted its input.

## 0.2.0 - 2026-08-28

### Added

- Added strict 256-bit execution identifiers for isolating coordinator runs.
- Added persistent and concurrent off-chain executions, including one-off registration and clean shutdown once the execution reached `ProgramFinished` (superseded by explicit `request_shutdown` in 0.2.1).
- Added batched input-mask reservation and masked-input submission APIs.
- Added voting-based round transitions so execution control no longer depends on one designated party.

### Changed

- Centralized package metadata and dependency versions in the workspace manifest.
- Updated the coordinator libraries to the 0.1.1 Stoffel networking, VM types, and MPC protocol crates.
- Reduced repeated client-certificate traffic and bound preprocessing masks to exact client input ranges.
- Documented the split workspace, published packages, and 0.2.0 installation paths.

### Fixed

- Fixed duplicate connections, completed subscriptions, straggling parties, and concurrent execution cleanup from blocking other coordinator work.
- Fixed input-share requests being rejected incorrectly and drained stale messages before execution state is reused.
- Made test crypto-provider initialization idempotent when another dependency has already installed Rustls's process-wide provider.

## 0.1.0 - 2026-06-22

### Added

- Initial release-prep metadata for the `stoffel-mpc-coordinator` crate.
- Coordinator trait and round model for Stoffel MPC protocol execution.
- Off-chain coordinator over secure JSON-RPC with mutual TLS.
- On-chain coordinator integration with the Stoffel coordinator smart contract via Alloy.
- Support for HoneyBadger `RobustShare` and Feldman/Shamir verifiable shares through the `ShareBound` abstraction.
- Test/deployment binaries for contract deployment, local coordinator startup, and identity generation.

### Known limitations

- crates.io publishing is blocked until the pinned Stoffel Solidity SDK binding crates are published or removed from the public dependency graph.
