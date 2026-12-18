# Stoffel MPC Coordinator Libraries

`stoffel-mpc-coordinator` provides coordinator primitives for Stoffel MPC workflows. It manages the full protocol lifecycle: preprocessing, input-mask reservation, input collection, MPC execution, and output distribution.

The workspace contains these libraries:

- [`stoffel-mpc-coordinator-shared`](https://crates.io/crates/stoffel-mpc-coordinator-shared): shared coordinator traits, execution identifiers, protocol rounds, RPC utilities, and test helpers.
- [`stoffel-mpc-coordinator-off-chain`](https://crates.io/crates/stoffel-mpc-coordinator-off-chain): secure JSON-RPC coordination over mutual TLS for local or non-chain deployments.
- `stoffel-mpc-coordinator-on-chain`: Ethereum smart-contract coordination via Alloy and the Stoffel Solidity bindings; currently workspace-only.
- `stoffel-mpc-coordinator-bins`: deployment and local-development binaries; currently workspace-only.

## Installation

Add the off-chain coordinator library with:

```toml
[dependencies]
stoffel-mpc-coordinator-off-chain = "0.3.0"
```

The shared crate is pulled in automatically. Depend on `stoffel-mpc-coordinator-shared = "0.3.0"` directly when implementing against transport-independent coordinator traits and types.

## Package status

Version `0.3.0` publishes the shared and off-chain libraries. It is a breaking release: `0.2.0` and `0.3.0` peers do not interoperate, and the changes are listed in [`CHANGELOG.md`](CHANGELOG.md). The on-chain and binary crates remain excluded from crates.io because they depend on pinned Stoffel Solidity SDK binding crates from Git.

## Deploying the coordinator

Start Anvil using `anvil`.

Install a mock on-chain coordinator with
`DEPLOY_SK='0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' cargo run --bin deploy-contract -- --eth-node-addr ws://127.0.0.1:8545 --program program.stflb --t 1 --initial-mpc-nodes 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266,0x70997970C51812dc3A010C7d01b50e0d17dc79C8,0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC,0x90F79bf6EB2c4f870365E785982E1f101E93b906,0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65 --output-clients 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`.
Deployment derives the program hash, input count, and MPC backend threshold from the compiled program manifest.

For the off-chain coordinator, generate self-signed P-256 identities with the `generate-ids` shell
script in the repository root (requires `openssl`): `./generate-ids ids 2 5` (output directory
`ids`, which must not exist yet, 2 clients, 5 nodes). Certificates are written to
`ids/pub/{coord.crt,clients/clientN.crt,nodes/nodeN.crt}` and DER private keys to
`ids/priv/{coord.der,clients/clientN.der,nodes/nodeN.der}`. The `generate-ids` Rust binary is a
lower-level tool that creates a single certificate/key pair:
`cargo run --bin generate-ids -- --cert coord.crt --key coord.der --subject-alt-names coord`.

Then run the off-chain coordinator. It registers one execution at startup — its program, its
entry function, its client slot table and its admission policy — and mints that execution's
256-bit identity itself, printing it as `Minted execution <id> (registration nonce <nonce>)`.
The identity is the coordinator's to issue: nodes learn it, with everything else they need to run
the execution, from the node-only `sub_executions` subscription, and clients are told it out of
band.

`cargo run --bin run-coord -- --program program.stflb --entry main --server-cert ids/pub/coord.crt --server-key ids/priv/coord.der --t 1 --node-certs ids/pub/nodes/node0.crt,ids/pub/nodes/node1.crt,ids/pub/nodes/node2.crt,ids/pub/nodes/node3.crt,ids/pub/nodes/node4.crt --client-bindings 0=ids/pub/clients/client0.crt --operator-certs ids/pub/operator.crt`. `--operator-certs` names the identities allowed to submit and abort further executions over the authenticated link; with none, the coordinator runs only the execution these flags registered.

`--entry` names the function a node calls in the compiled program, and defaults to `main`.

For durable standing storage, pass `--storage-catalog <path>` on a persistent
volume. The coordinator records each tenant, program build, and optional storage
instance before publishing the execution. The authenticated operators can read
the catalog through the paginated `list_storage_scopes` RPC. Values and secret
shares remain in each party's local storage.

Besides its required `client_slots`, an execution request may have a pool of
optional client slots, `optional_clients` (`count`, `input_count` and
`window_seconds`). The two pools are numbered separately, each from 0: a client
associates with `pool: Optional` and a range of optional slots, a pre-registered
client names its pool next to its slot, and admissions and admission records
carry the pool. Optional slots take `input_count` inputs each and receive no
outputs; their inputs come after the required slots' inputs. An optional client
connects by binding an optional slot and reserving its input masks; the window
opens when the execution enters `InputMaskReservation`. `InputCollection` waits
until every required client has reserved and the window has closed, or every
optional slot has connected. The admission set frozen then names only the
optional clients that connected, and those must submit like required clients.
Optional slots are refused once the window has closed.

An execution request may set `direct_inputs` (with `grace_period_seconds`, how long the
parties wait for the clients to connect to them), under
either admission policy and with or without optional clients. Its clients then send
their inputs straight to the parties, which run the backend's client input protocol
with them over their mesh, so the coordinator reserves no masks and collects no
inputs: a client's admission names no input range. Open clients still bind their
slots here; the optional clients' window then opens with `Preprocessing`, and an
optional client has connected once it has bound its slot. The parties skip from
`Preprocessing` to `MPCExecution` once every required slot is bound and the window
has closed or every optional slot is bound. That freezes the admission set with
every bound slot, which the parties check the clients against; which clients took
part is for the parties to agree on, from the clients that connect to them within
the grace period. The optional window bounds only how long open optional clients may
bind their slots here; the grace period is independent of it. The coordinator still
drives the rounds and delivers outputs.

With `--program`, the client slots come from the program's IO manifest (its `client_slot`s must be
`0..k`), and the registration hash is `program_hash_of` the program bytes; `--hash <64-hex>`
registers a hash instead, with the slots given as `--client-io <inputs>:<outputs>,…`.
`--one-off` drains and exits once the retirement quorum of nodes has acknowledged the execution in
a terminal round; omit it for a standing coordinator.
`--one-off-output-retention-secs <n>` (default 30) is how long a one-off coordinator stays up after
the program finished, so that clients that left after submitting can still fetch their outputs.

Client admission is chosen per execution with `--admission`:

- `pre-registered` (the default) binds one client certificate to each slot, from
  `--client-certs <certs>` in slot order or `--client-bindings <slot>=<cert>,…`.
- `open` lets any certificate holder bind a free slot, first come, first served. Use it only where
  reaching the coordinator is already access-controlled.

`open` requires `--association-deadline-secs` and `--input-deadline-secs`: an execution whose
slots are not all bound, or whose masked inputs are not all submitted, by then is aborted.

A pre-registered client is named by its certificate, or, for a browser client that authenticates
with a passkey, by the passkey's raw public key (an uncompressed P-256 point, the form the client
catalog stores), which has no certificate.

### Peer authentication

Two independent checks authenticate the native mTLS connections, and both apply by default:

- **Cohort CA.** `--cohort-ca-root <root>` (PEM or DER) makes the listener accept only client
  certificates (clients, nodes and operators) issued under the cohort's CA; a client library
  configured with `CohortTrust::PinnedRoot` likewise requires the server's certificate to chain to
  it and to name the dialed address. A listener on a non-loopback `--addr` requires either
  `--cohort-ca-root` or `--allow-self-signed-cohort`, which accepts any self-signed certificate
  and is for local development only.
- **Server key pin.** Every client connection admits only the key it expects: the coordinator's
  exact key, or a node of the roster. `ServerPin::Unpinned` opts out, for a caller that does not
  know the server's key and relies on the cohort CA alone.

### Browser listener

A coordinator can additionally serve browser clients over ordinary server-authenticated TLS
(browsers cannot present TLS client certificates):

```sh
cargo run --bin run-coord -- ... \
  --browser-addr 0.0.0.0 --browser-port 31416 \
  --browser-tls-cert-chain fullchain.pem --browser-tls-key privkey.pem \
  --webauthn-rp-id vote.example.com \
  --browser-audience coordinator.example.com:31416
```

The browser certificate chain should be CA-issued: browsers reject a self-signed certificate on a
WebSocket handshake without offering a prompt. `--webauthn-rp-id` is the site's hostname exactly
as shown in the browser's URL bar, and the nodes' browser listeners must use the same.
`--browser-audience` is the `host[:port]` browsers dial to reach this listener, as
`new URL(url).host` gives it; each node's listener has its own, and no two servers may share one.
`--client-cert-dir` and `--client-credential-id-dir` (`{client_name}.crt` raw public keys and
`{client_name}.id` WebAuthn credential IDs) let a passkey bind look its credential up directly
instead of scanning the execution's pre-registered identities.

## Library overview

This library is generic over the share type used by the underlying MPC protocol.

## Share Types

The coordinator is parameterized as `<F: FftField, S: ShareBound<F>>`, where `S` is the share type used throughout the protocol. `ShareBound<F>` bundles the constraints the coordinator places on a share:

- **`SecretSharingScheme<F>`**: exposes secret reconstruction (`recover_secret`) and share generation (`compute_shares`).
- **`CanonicalSerialize` / `CanonicalDeserialize`**: shares are transmitted as compressed bytes over JSON-RPC.
- **`Clone`, `Send`, `'static`**: required for use across async Tokio tasks.

Two concrete share types are provided. Off-chain startup selects between them from the running
program manifest when `--program` is provided:

| Manifest backend | Share type | Description |
|---|---|---|
| `honeybadger` | `RobustShare<F>` | Plain Shamir share used by HoneyBadger MPC |
| `avss` | `FeldmanShamirShare<F, G>` | Shamir share with group-element commitments for verifiable secret sharing |

To add a new share type, implement `ShareBound<F>` for it, paying particular attention to `compute_masked_input`, which subtracts a mask share from a masked input while preserving any per-share metadata.

## Protocol Rounds

Every protocol execution traverses these rounds in order:

```
Idle → Preprocessing → InputMaskReservation → InputCollection → MPCExecution → OutputDistribution → ProgramFinished
```

A voting mechanism drives all round transitions. Clients and nodes subscribe to round notifications and receive them to stay in sync.

## The `Coordinator` Trait

Both on-chain and off-chain coordinators implement `Coordinator<F, S>`, which exposes:

- **Transitioning methods**: `start_preprocessing`, `reserve_input_masks`, `collect_inputs`, `start_mpc`, `send_output`, `finalize`, `reset_coord`
- **Node methods**: `wait_for_round`, `wait_for_indices`, `wait_for_inputs`, `send_output_shares`
- **Client methods**: `reserve_mask_index`, `send_masked_input`, `obtain_outputs`

## On-Chain Coordinator

`on_chain::OnChainCoordinator<P, F, S>` integrates with the `StoffelCoordinator` Ethereum smart contract via [Alloy](https://alloy.rs). Key behaviors:

- **Role management**: contract events and calls assign roles (party, designated party) to nodes.
- **Index reservation**: clients reserve input-mask indices via contract calls; the coordinator tracks ownership through `ReservedInputEvent` events.
- **Client authentication**: clients sign a nonce with their Ethereum private key; nodes verify the signature against the Ethereum address registered in the contract, binding the client's TLS identity to its Ethereum identity.
- **Input collection**: clients submit masked inputs (`x + m`) to the contract; nodes listen for `MaskedInputEvent` and compute a share of the unmasked input by subtracting their mask share.
- **Output distribution**: output shares are HPKE-encrypted for each client and delivered via the contract.

Client identities are Ethereum `Address` values. The on-chain node-side RPC server (`on_chain::node_rpc::NodeRPCServer`) watches for `ReservedInputEvent` from the contract to learn which client holds which mask index, then serves the corresponding mask share to the authenticated client.

## Off-Chain Coordinator

The off-chain coordinator operates over JSON-RPC (WebSockets) with mutual TLS, without any blockchain dependency. It consists of two components:

- **`OffChainCoordinatorServer<C>`**: the coordinator RPC server. It is generic over the connection type `C: RPCServerConnection<Internal = CoordinatorRPCServerSharedBase>`, so developers can extend per-connection state. `OffChainCoordinatorConnection` is the ready-to-use implementation embedders serve.
- **`OffChainCoordinatorClient<F, S>`**: the RPC client used by both MPC nodes and MPC clients to communicate with the coordinator.

Key behaviors:

- **Node roster**: the coordinator is built from a `NodeRoster` of node certificates and serves it unchanged for its lifetime through `get_node_roster`. Nodes and clients connect with `CoordinatorLink`, which pins the coordinator's key and fetches and verifies the roster once.
- **Minted execution identity**: the coordinator draws every execution's 256-bit `ExecutionId` itself when the execution is registered; no caller supplies one. `register_execution` takes an `ExecutionRequest` with no identity in it and returns the `RegisteredExecution` it minted.
- **Publication to the roster**: roster nodes learn what to run from the node-only `sub_executions` subscription, which publishes `ExecutionNotice::Prepare` for each execution and `Cancel` when one is aborted or forgotten. A subscription opens with a snapshot of every execution the coordinator still wants *that* node to run, closed by `SnapshotComplete`; the snapshot is authoritative in both directions, so a node stops whatever it is running that the snapshot does not name. The snapshot is per node, and it still names an execution the subscriber has not acknowledged even after the retirement quorum and in a terminal round, so a healthy straggler is never told to abandon its own unfinished work. A node that cannot keep up has its stream closed and resubscribes onto a fresh snapshot.
- **Round management**: parties trigger transitions by calling `transition(Round)` over RPC; all subscribers receive the corresponding event. An execution that misses its association or input deadline ends in the terminal `Round::Aborted`.
- **Registration and admission**: a registration fixes an execution's program, entry function, client slot table and admission policy (`PreRegistered` or `Open`). Clients bind a slot with `associate_client`, keyed on their mTLS identity, and name the range of slots they can use: only the client knows from the program what each slot is for. Node transport never lists client certificates. A `PreRegistered` entry names the slot it owns, so its position in the list is free to be the execution-local client ordinal a node numbers its clients by.
- **Index reservation and input**: an admitted client reserves exactly its slot's input range during `InputMaskReservation`, and submits all of its masked inputs in one call signed with its certificate key. Reservations are broadcast to `sub_reserved_indices` subscribers, including MPC nodes.
- **Mask-share distribution**: each MPC node runs a `node_rpc::NodeRPCServer`, registers the admitted reservations it fetched with `get_client_admissions`, and delivers each mask share only to the certificate that holds its index. The client pins every node by roster membership, attributes each share to the node's roster position, and reconstructs the mask locally.
- **Output distribution**: MPC nodes HPKE-seal their output shares under the admitted client's P-256 public key, sign them, and call `send_output_shares`; the client's `obtain_output_shares` subscription receives one `SealedOutputShares` per node.
- **Bound VM IO layout**: `.stflb` bytecode can carry a client IO manifest built from `ClientStore.take_share*` and client-output calls. `run-coord --program` turns its `client_slot`s into the registration's slot table: each slot's input count fixes its input range, and its output count its output rights. Scalar IO types stay with the SDK/VM manifest and are not interpreted by the coordinator. On-chain contracts/events do not yet carry this layout metadata; equivalent Solidity support is deferred.
- **Authentication**: all connections use TLS 1.3 with mutual authentication, and every client-side connection pins its server's key; with a cohort CA root configured, certificates must also chain to it (see [Peer authentication](#peer-authentication)). The coordinator identifies a caller by its certificate's public key.
- **Late-subscriber safety**: events and submissions recorded before a subscription opens are replayed to it, in order, before it parks for live items.

### Browser clients

`browser_rpc` exposes polling JSON-RPC methods (`browser_execution_status`, `browser_round`,
`browser_reserve_mask_indices`, `browser_submit_masked_inputs`, `browser_output_shares`, ...) on a
separate, server-authenticated TLS listener (`OffChainCoordinatorServer::start_coord_with_browser_tls`,
`NodeRPCServer::start_with_browser_tls`). Because a browser cannot present a TLS client
certificate, each request is signed with a P-256 session key and carries a timestamp and a random
nonce for replay protection. The signature also covers
`SHA-256(audience)`, between the body hash and the session token, where `audience` is the
`host[:port]` of the server the request is for. A server refuses a request signed for another one,
so a malicious node cannot relay a browser's requests to collect its mask shares. The browser must
take the audience from the URL it was configured with, never from a server's answer. A session is bound once per execution, on the coordinator and on each
node:

- In a pre-registered execution, a WebAuthn assertion by the client's passkey over the session's
  signing and encryption keys binds them to the pre-registered identity
  (`browser_bind_webauthn_identity`).
- In an open execution, the session signing key is itself the identity, and a signature by it over
  `SHA-256("stoffel-browser-open-bind-v1" || execution_id || ecdsa_public_key || ecdh_public_key)`
  binds it to the lowest free slot of `client_slots` (`browser_bind_open_identity`). This shows only
  that the caller holds the key, not who it is.

The coordinator binds the identity to its slot with `associate_client`, as for a native client. A
browser signs its masked inputs with the session key, and the submission names that key; a node
accepts it only for a session its own browser listener bound to the same client in that execution,
and seals the client's outputs to that session's encryption key. A node that serves browsers hands
`NodeRPCServer::browser_sessions` to its coordinator client with `with_browser_sessions`.

### Extending the coordinator

The off-chain coordinator is split into two RPC trait layers:

1. **`StoffelCoordinatorRPC`**: the developer-facing interface containing only the round-transition methods (`start_preprocessing`, `reserve_input_masks`, etc.). Implement this on a custom connection type to embed application logic into each transition.
2. **`CoordinatorRPCBase<F, S>`**: pre-implemented by the library, covering index reservation, input submission, output distribution, and all subscriptions.

## Common Features

- **HPKE encryption**: output shares are encrypted.
- **Threshold**: secret reconstruction requires `2t + 1` shares; both the coordinator and clients enforce this before forwarding or accepting outputs.
- **Testing utilities**: `self_signed_certs` provides `server_cert()` / `client_cert()` helpers. `setup_test()` ensures a default `rustls` crypto provider is available before tests create TLS connections.
