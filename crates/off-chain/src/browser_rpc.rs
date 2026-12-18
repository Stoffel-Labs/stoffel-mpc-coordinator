//! Polling JSON-RPC methods for browser clients, served over ordinary server-authenticated TLS
//! (see `stoffel_mpc_coordinator_shared::rpc::start_coord_browser_tls`) instead of the mutual
//! TLS the rest of this crate uses.
//!
//! The native transport authenticates a client once per connection, at the TLS handshake, by
//! requiring and verifying a client certificate. A browser's `WebSocket` API has no equivalent:
//! there is no way for page script to present a TLS client certificate. So instead, every
//! method here takes a `SignedBrowserRequest` and authenticates it individually, at the
//! application layer: the browser signs `method || execution_id || created || nonce ||
//! sha256(body) || sha256(audience) || session_token` with a P-256 session key it fully controls (see the
//! `stoffel-wasm-client` crate), and `authenticate` verifies that signature and rejects a
//! request whose `created` timestamp has aged out of a short freshness window, or whose
//! `nonce` (16 CSPRNG-random bytes, fresh per request) has already been seen within that same
//! window - the pattern RFC 9421 (HTTP Message Signatures) itself defines for this.
//!
//! `audience` names the server the request is for: the host and port of the URL the browser
//! dialed (`BrowserListener::audience`). Without it a malicious node could relay a browser's bind
//! to another node, pass that node's token off as its own, and forward the requests the browser
//! then signs, to collect the client's mask shares. The browser must take the audience from its
//! own configuration, never from a server's answer.
//!
//! A session is bound once per execution, on the coordinator and on every node separately:
//!
//! - Pre-registered executions (`browser_bind_webauthn_identity`): the client's identity is the
//!   public key of its registered passkey. A WebAuthn assertion by that passkey over the hash of
//!   the session's signing and encryption keys binds the session to the identity.
//! - Open executions (`browser_bind_open_identity`): the session signing key is itself the
//!   client's identity, and a signature by it over the execution and both session keys binds it.
//!
//! The coordinator binds the identity to its slot through `associate_client`, exactly as for a
//! native client. A browser signs its masked inputs with the session key, since it cannot sign
//! with a passkey outside a WebAuthn ceremony; the submission names that key, and each node
//! accepts it only for a session it bound to the same client itself (`BrowserSessions`), so the
//! coordinator relaying the submission cannot substitute a key of its own. For the same reason a
//! node seals a browser client's outputs to the encryption key of a session it bound itself.

use crate::{
    node_rpc::NodeRPCServerInternal, AssignedMaskShare, ClientIdentity, CoordinatorRPCBaseServer,
    CoordinatorRPCServerConnectionBase, CoordinatorRPCServerSharedBase, Round, SealedOutputShares,
    WireBytes,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonrpsee::{
    core::RpcResult,
    server::{Methods, RpcModule},
    types::ErrorObjectOwned,
};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use rand::RngCore;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{hash_map::Entry, HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use stoffel_mpc_coordinator_shared::{
    rpc::{RPCServerHandle, RpcServerLimits},
    AdmissionPolicy, AssociationRequest, ClientAdmission, ClientIndex, ClientPool, ClientSlotRange,
    CoordinatorError, ExecutionId, OutputRights, RegistrationNonce,
};
use tokio::sync::Mutex;

const AUTH_DOMAIN: &[u8] = b"stoffel-browser-rpc-auth";
const AUTH_ERROR: i32 = -32050;
const BAD_BODY: i32 = -32602;
const NOT_REGISTERED: i32 = -32016;
const NOT_ADMITTED: i32 = -32012;
/// How long a signed request stays valid, and how long `NonceBook` needs to
/// remember a nonce to catch a replay of it - generous enough for normal RPC
/// latency and browser/server clock drift.
const NONCE_WINDOW_SECONDS: u64 = 120;
/// Sessions kept per client and execution. A browser binds again after losing its stored
/// keys; past this many, the oldest session that has not submitted is forgotten.
const MAX_SESSIONS_PER_CLIENT: usize = 8;

/// Where a browser listener listens and how it authenticates browsers.
#[derive(Clone, Debug)]
pub struct BrowserListener {
    pub addr: String,
    pub port: u16,
    /// An ordinary PEM certificate chain and key, typically CA-issued: a browser has no prompt
    /// to accept a self-signed certificate on a raw WebSocket handshake.
    pub cert_chain_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    /// The WebAuthn relying party ID, the site's own hostname (`vote.example.com`). The expected
    /// origin is `https://{webauthn_rp_id}`.
    pub webauthn_rp_id: String,
    /// This server's own name in signed requests: the authority browsers dial, exactly as
    /// JavaScript's `new URL(url).host` gives it (lowercase, with the port unless it is 443),
    /// e.g. `party0.example.com:31416`. Every server of a deployment must have a different one,
    /// since a request signed for one server is valid at any other with the same audience.
    pub audience: String,
    /// Coordinator only: `(client_cert_dir, client_credential_id_dir)`, see
    /// `load_credential_id_index`. `None` binds every passkey by scanning the execution's
    /// pre-registered identities.
    pub client_credential_id_dirs: Option<(PathBuf, PathBuf)>,
    pub limits: RpcServerLimits,
}

pub(crate) async fn start_browser_listener(
    browser: &BrowserListener,
    methods: Methods,
) -> Result<RPCServerHandle, CoordinatorError> {
    check_audience(&browser.audience).map_err(CoordinatorError::BindError)?;
    stoffel_mpc_coordinator_shared::rpc::start_coord_browser_tls(
        &browser.addr,
        browser.port,
        browser.cert_chain_pem.clone(),
        browser.key_pem.clone(),
        methods,
        browser.limits,
    )
    .await
}

/// Refuses an audience no browser would sign, which would otherwise only show up as every
/// request failing its signature check.
fn check_audience(audience: &str) -> Result<(), String> {
    let canonical = url::Url::parse(&format!("wss://{audience}/"))
        .ok()
        .and_then(|url| {
            let host = url.host_str()?.to_string();
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        });
    if canonical.as_deref() == Some(audience) {
        return Ok(());
    }
    Err(format!(
        "invalid browser audience {audience:?}: expected the host[:port] browsers dial, as \
         `new URL(url).host` gives it{}",
        canonical.map_or_else(String::new, |canonical| format!(" ({canonical:?})"))
    ))
}

#[derive(Clone, Debug, Deserialize)]
struct SignedBrowserRequest {
    /// The session signing key, as an uncompressed SEC1 point.
    public_key: Vec<u8>,
    /// Unix timestamp (seconds) the request was signed at - bounds how long
    /// it stays valid (see `NONCE_WINDOW_SECONDS`). Does not by itself
    /// prevent replay within that window; `nonce` below does.
    created: u64,
    /// 16 CSPRNG-random bytes, fresh per request - the actual replay check
    /// (`NonceBook::accept` rejects one it's already seen within the
    /// freshness window). Deliberately not a counter: a shared, ordered
    /// counter is exactly what let multiple tabs (each with independent
    /// client-side state) collide, and what a reload could lose track of.
    nonce: Vec<u8>,
    signature: Vec<u8>,
    body: Vec<u8>,
    /// The token the bind returned, which `authenticate` resolves to the session's client
    /// identity and execution. Always required.
    session_token: String,
}

/// One WebAuthn assertion (the response of a `navigator.credentials.get()`
/// call), in the byte layout the browser client library sends: raw bytes
/// exactly as the corresponding `AuthenticatorAssertionResponse` fields.
#[derive(Clone, Debug, Deserialize)]
struct WebauthnAssertion {
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    /// DER-encoded ECDSA-P256-SHA256, per the WebAuthn spec - unlike the
    /// raw `r || s` this file's own `SignedBrowserRequest` signatures use.
    signature: Vec<u8>,
}

/// Request body for the coordinator's `browser_bind_webauthn_identity`.
#[derive(Clone, Debug, Deserialize)]
struct BindWebauthnIdentity {
    execution_id: ExecutionId,
    assertion: WebauthnAssertion,
    /// The freshly-generated, non-extractable ECDSA key that will sign
    /// every subsequent `browser_*` request and the masked inputs of this session.
    ecdsa_public_key: Vec<u8>,
    /// The freshly-generated, non-extractable ECDH key output shares will
    /// be sealed to for this session.
    ecdh_public_key: Vec<u8>,
    /// WebAuthn's `credential.rawId`, a fast-path lookup key into the coordinator's
    /// `credential_id_index` before it falls back to scanning the execution's identities.
    /// Empty means "go straight to the scan".
    #[serde(default)]
    credential_id: Vec<u8>,
}

/// Request body for a node's `browser_bind_webauthn_identity`. A node holds no admission
/// roster of its own to scan, so the browser names the identity the coordinator's bind
/// resolved; the node accepts it only if the assertion verifies against that exact key.
#[derive(Clone, Debug, Deserialize)]
struct BindWebauthnIdentityToNode {
    execution_id: ExecutionId,
    client_identity: ClientIdentity,
    assertion: WebauthnAssertion,
    ecdsa_public_key: Vec<u8>,
    ecdh_public_key: Vec<u8>,
}

/// Request body for `browser_bind_open_identity`, on the coordinator and on the nodes. A browser
/// joining an open execution has no registered identity: its session ECDSA key is its identity,
/// and `signature` (raw `r || s`, by that key, over `open_bind_challenge`) shows it holds the
/// key. Only the coordinator reads `client_slots`, and requires it: it binds the lowest free one,
/// exactly as `associate_client` does for a native client.
#[derive(Clone, Debug, Deserialize)]
struct BindOpenIdentity {
    execution_id: ExecutionId,
    ecdsa_public_key: Vec<u8>,
    ecdh_public_key: Vec<u8>,
    signature: Vec<u8>,
    #[serde(default)]
    client_slots: Option<ClientSlotRange>,
}

/// A bind's answer. `client_admission` is the slot the coordinator bound, which the browser
/// needs to reserve and sign its inputs; a node's answer leaves it out.
#[derive(Clone, Debug, Serialize)]
struct BindingResponse {
    session_token: String,
    /// The identity the session acts as: the passkey's key, or the session key itself under
    /// open admission. A browser names it when it binds to each node.
    client_identity: ClientIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_admission: Option<ClientAdmission>,
}

#[derive(Clone, Debug)]
struct BrowserSession {
    client_identity: ClientIdentity,
    ecdsa_public_key: Vec<u8>,
    ecdh_public_key: Vec<u8>,
}

#[derive(Default)]
struct ClientSessions {
    /// Oldest first.
    sessions: Vec<BrowserSession>,
    /// The signing key of the session whose masked inputs were accepted. Its encryption key is
    /// the one outputs are sealed to, whatever is bound later.
    submitting: Option<Vec<u8>>,
}

#[derive(Default)]
struct SessionTable {
    /// Each token acts for one execution only.
    by_token: HashMap<String, (ExecutionId, BrowserSession)>,
    by_client: HashMap<(ExecutionId, ClientIdentity), ClientSessions>,
}

impl SessionTable {
    fn insert(&mut self, execution_id: ExecutionId, session: BrowserSession) -> String {
        let client = self
            .by_client
            .entry((execution_id, session.client_identity.clone()))
            .or_default();
        client
            .sessions
            .retain(|bound| bound.ecdsa_public_key != session.ecdsa_public_key);
        if client.sessions.len() >= MAX_SESSIONS_PER_CLIENT {
            let submitting = client.submitting.clone();
            if let Some(oldest) = client
                .sessions
                .iter()
                .position(|bound| Some(&bound.ecdsa_public_key) != submitting.as_ref())
            {
                let forgotten = client.sessions.remove(oldest);
                self.by_token.retain(|_, (bound_execution, bound)| {
                    *bound_execution != execution_id
                        || bound.ecdsa_public_key != forgotten.ecdsa_public_key
                });
            }
        }
        let client = self
            .by_client
            .get_mut(&(execution_id, session.client_identity.clone()))
            .expect("inserted above");
        client.sessions.push(session.clone());
        loop {
            let mut token_bytes = [0u8; 32];
            rand::rng().fill_bytes(&mut token_bytes);
            let token = URL_SAFE_NO_PAD.encode(token_bytes);
            if let Entry::Vacant(entry) = self.by_token.entry(token.clone()) {
                entry.insert((execution_id, session));
                return token;
            }
        }
    }

    fn session(
        &self,
        execution_id: ExecutionId,
        client: &ClientIdentity,
        ecdsa_public_key: &[u8],
    ) -> Option<&BrowserSession> {
        self.by_client
            .get(&(execution_id, client.clone()))?
            .sessions
            .iter()
            .find(|session| session.ecdsa_public_key == ecdsa_public_key)
    }
}

/// The browser sessions one process bound, per execution and client. The coordinator keeps one
/// for its browser listener; every node keeps its own, filled only by its own browser listener,
/// and hands it to its `OffChainCoordinatorClient` (`with_browser_sessions`), which checks
/// browser submissions and seals browser outputs against it rather than trusting the coordinator.
#[derive(Clone, Default)]
pub struct BrowserSessions(Arc<Mutex<SessionTable>>);

impl BrowserSessions {
    /// Whether this process bound `session_key` as a session of `client` in `execution_id`.
    pub async fn is_bound(
        &self,
        execution_id: ExecutionId,
        client: &ClientIdentity,
        session_key: &[u8],
    ) -> bool {
        self.0
            .lock()
            .await
            .session(execution_id, client, session_key)
            .is_some()
    }

    /// Records that the session `session_key` submitted `client`'s inputs, which fixes the key
    /// `output_key` returns for good. A key this process never bound is ignored.
    pub async fn pin_submitting_session(
        &self,
        execution_id: ExecutionId,
        client: &ClientIdentity,
        session_key: &[u8],
    ) {
        let mut table = self.0.lock().await;
        if table.session(execution_id, client, session_key).is_none() {
            return;
        }
        if let Some(sessions) = table.by_client.get_mut(&(execution_id, client.clone())) {
            sessions.submitting = Some(session_key.to_vec());
        }
    }

    /// The key to seal `client`'s outputs to: the encryption key of the session that submitted
    /// its inputs, otherwise of the session bound last; `None` when this process bound no
    /// session for it, as for a native client.
    pub async fn output_key(
        &self,
        execution_id: ExecutionId,
        client: &ClientIdentity,
    ) -> Option<Vec<u8>> {
        let table = self.0.lock().await;
        let sessions = table.by_client.get(&(execution_id, client.clone()))?;
        let session = match &sessions.submitting {
            Some(submitting) => sessions
                .sessions
                .iter()
                .find(|session| &session.ecdsa_public_key == submitting),
            None => sessions.sessions.last(),
        }?;
        Some(session.ecdh_public_key.clone())
    }

    /// Forgets every session of `execution_id`, once it is over.
    pub async fn forget_execution(&self, execution_id: ExecutionId) {
        let mut table = self.0.lock().await;
        table
            .by_token
            .retain(|_, (bound_execution, _)| *bound_execution != execution_id);
        table
            .by_client
            .retain(|(bound_execution, _), _| *bound_execution != execution_id);
    }

    async fn insert(&self, execution_id: ExecutionId, session: BrowserSession) -> String {
        self.0.lock().await.insert(execution_id, session)
    }

    #[cfg(test)]
    pub(crate) async fn bind_for_test(
        &self,
        execution_id: ExecutionId,
        client: &ClientIdentity,
        ecdsa_public_key: &[u8],
        ecdh_public_key: &[u8],
    ) {
        self.insert(
            execution_id,
            BrowserSession {
                client_identity: client.clone(),
                ecdsa_public_key: ecdsa_public_key.to_vec(),
                ecdh_public_key: ecdh_public_key.to_vec(),
            },
        )
        .await;
    }
}

#[derive(Clone, Debug, Deserialize)]
struct BrowserCall {
    execution_id: ExecutionId,
    request: SignedBrowserRequest,
}

/// Params for `browser_round` - deliberately just the execution id, no
/// `SignedBrowserRequest` wrapper. See that method's registration for why
/// it's the one `browser_*` RPC that doesn't require authentication.
#[derive(Clone, Debug, Deserialize)]
struct PublicRoundQuery {
    execution_id: ExecutionId,
}

#[derive(Clone, Debug, Deserialize)]
struct MaskRange {
    start: u64,
    count: u64,
}

/// Body of `browser_submit_masked_inputs`: the client's whole admitted range, as
/// `submit_masked_inputs` takes it. `signature` is raw `r || s` by the session key over
/// `masked_inputs_signing_bytes`.
#[derive(Clone, Debug, Deserialize)]
struct BrowserMaskedInputs {
    first_index: u64,
    masked_inputs: Vec<WireBytes>,
    signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize)]
struct BrowserExecutionStatus {
    round: Round,
    /// What `masked_inputs_signing_bytes` binds besides the inputs.
    registration_nonce: RegistrationNonce,
    client_index: u32,
    input_indices: Vec<u64>,
    total_inputs: u64,
    reserved_inputs: u64,
    submitted_inputs: u64,
    /// Slots that take inputs.
    total_clients: u64,
    submitted_clients: u64,
    own_input_reserved: bool,
    own_input_submitted: bool,
    /// Sealed output items received so far, one per node.
    output_items: u64,
    /// Whether `output_items` reached `2t + 1` (at most `n`), enough for either backend to
    /// reconstruct when at most `t` nodes are faulty.
    output_ready: bool,
}

/// `(created, nonce)` pairs seen recently for one `(execution_id, identity)`.
type SeenNonces = VecDeque<(u64, [u8; 16])>;
const MAX_TRACKED_NONCES: usize = 65_536;
const MAX_NONCES_PER_IDENTITY: usize = 4_096;

/// Tracks recently-seen `(created, nonce)` pairs per `(execution_id,
/// identity)`, within a sliding `NONCE_WINDOW_SECONDS` window - see the
/// module doc for why this replaces a simple monotonic counter. Every key
/// that can reach `accept` has already passed `browser_bind_webauthn_identity`'s
/// roster check (see `authenticate` and `SignedBrowserRequest::session_token`),
/// so the identity space here is bounded by the execution's actual roster,
/// not by attacker-chosen input - no separate cap on tracked identities is
/// needed on top of the per-key window.
#[derive(Default)]
struct NonceBook {
    seen: HashMap<(ExecutionId, ClientIdentity), SeenNonces>,
}

impl NonceBook {
    fn accept(
        &mut self,
        execution_id: ExecutionId,
        identity: &ClientIdentity,
        created: u64,
        nonce: [u8; 16],
        now: u64,
    ) -> RpcResult<()> {
        if now.abs_diff(created) > NONCE_WINDOW_SECONDS {
            return Err(auth_error(
                "request timestamp is outside the accepted window",
            ));
        }
        // Sweep all keys, including executions that will never be requested
        // again. Never evict a still-valid nonce to make room for a new one.
        self.seen.retain(|_, entries| {
            entries.retain(|(created, _)| now.saturating_sub(*created) <= NONCE_WINDOW_SECONDS);
            !entries.is_empty()
        });
        if self.seen.values().map(VecDeque::len).sum::<usize>() >= MAX_TRACKED_NONCES {
            return Err(auth_error("request nonce capacity exceeded"));
        }
        let key = (execution_id, identity.clone());
        let entries = self.seen.entry(key).or_default();
        entries.retain(|(created, _)| now.saturating_sub(*created) <= NONCE_WINDOW_SECONDS);
        if entries.iter().any(|(_, seen_nonce)| *seen_nonce == nonce) {
            return Err(auth_error("request nonce was already used"));
        }
        if entries.len() >= MAX_NONCES_PER_IDENTITY {
            return Err(auth_error("identity request nonce capacity exceeded"));
        }
        entries.push_back((created, nonce));
        Ok(())
    }
}

#[cfg(test)]
mod nonce_budget_tests {
    use super::*;

    #[test]
    fn nonce_budget_rejects_growth_without_evicting_replay_protection() {
        let mut book = NonceBook::default();
        let id = ExecutionId::from_bytes([1; 32]);
        for value in 0..MAX_NONCES_PER_IDENTITY {
            let mut nonce = [0; 16];
            nonce[..8].copy_from_slice(&(value as u64).to_le_bytes());
            book.accept(id, &vec![1], 1000, nonce, 1000).unwrap();
        }
        assert!(book.accept(id, &vec![1], 1000, [255; 16], 1000).is_err());
        assert!(book.accept(id, &vec![1], 1000, [0; 16], 1000).is_err());
        assert_eq!(book.seen[&(id, vec![1])].len(), MAX_NONCES_PER_IDENTITY);
        let later = 1000 + NONCE_WINDOW_SECONDS + 1;
        book.accept(id, &vec![2], later, [1; 16], later).unwrap();
        assert!(!book.seen.contains_key(&(id, vec![1])));
    }
}

/// Tracks the last-known WebAuthn `signCount` per registered credential (keyed
/// by `client_identity` - 1:1 with the credential's own ID in this system,
/// since each registration produces exactly one identity from exactly one
/// credential), independently per process (coordinator and each party keep
/// their own, matching `NonceBook`/`BrowserSessions` - no shared trust
/// dependency between them for this check either). Implements WebAuthn Level
/// 3 §7.2 step 20 exactly: skip the check when both the new and stored counts
/// are zero (covers authenticators - e.g. most synced/platform passkeys -
/// that never increment it, which is legitimate and common, not suspicious);
/// otherwise the new count must be strictly greater than the stored one, or
/// this is treated as a possible cloned authenticator and the bind is
/// rejected. In-memory only, so it resets on a process restart - a real but
/// bounded gap (the other five processes, if not also restarted at the same
/// moment, still catch a clone in that window).
#[derive(Default)]
struct SignCounts {
    last_known: HashMap<ClientIdentity, u32>,
}

impl SignCounts {
    fn accept(&mut self, identity: &ClientIdentity, sign_count: u32) -> RpcResult<()> {
        let stored = self.last_known.get(identity).copied().unwrap_or(0);
        if (sign_count != 0 || stored != 0) && sign_count <= stored {
            return Err(auth_error(
                "authenticator signCount did not increase - possible cloned authenticator",
            ));
        }
        self.last_known.insert(identity.clone(), sign_count);
        Ok(())
    }
}

/// Loads the coordinator's global credential-ID -> registered-public-key catalog from two
/// already-synced directories: `client_credential_id_dir` holds one `{client_name}.id` file
/// per registered voter (raw WebAuthn `credential.rawId` bytes - see
/// `materialize-registered-clients`), and `client_cert_dir` holds the matching
/// `{client_name}.crt` (the same raw SEC1 public key file StoffelVM's `StandingClientCatalog`
/// already loads party-side). A missing `client_credential_id_dir` yields an empty index, not
/// an error - the coordinator falls back to its existing roster-scan for every client in that
/// case, so nothing breaks for a deployment that hasn't materialized any `.id` files yet. A
/// `.id` file with no matching `.crt` is skipped, not fatal, for the same reason.
fn load_credential_id_index(
    client_cert_dir: &std::path::Path,
    client_credential_id_dir: &std::path::Path,
) -> std::io::Result<HashMap<Vec<u8>, ClientIdentity>> {
    let mut index = HashMap::new();

    let entries = match std::fs::read_dir(client_credential_id_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(index),
        Err(error) => return Err(error),
    };

    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("id") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        let credential_id = std::fs::read(&path)?;

        let cert_path = client_cert_dir.join(format!("{stem}.crt"));
        let public_key = match std::fs::read(&cert_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };

        index.insert(credential_id, public_key);
    }

    Ok(index)
}

struct CoordinatorBrowserState {
    coordinator: Arc<tokio::sync::Mutex<CoordinatorRPCServerSharedBase>>,
    nonces: Mutex<NonceBook>,
    sessions: BrowserSessions,
    /// Checked on every successful WebAuthn bind, before the session is recorded - see
    /// `SignCounts`'s doc.
    sign_counts: Mutex<SignCounts>,
    /// SHA-256 of the relying party ID (the site's own hostname) - checked
    /// against `authenticatorData`'s `rpIdHash` on every WebAuthn bind.
    rp_id_hash: [u8; 32],
    /// Checked against `clientDataJSON.origin` on every WebAuthn bind.
    origin: String,
    /// `BrowserListener::audience`: every signed request must name it.
    audience: String,
    /// Global credential-ID -> registered-public-key catalog, loaded once at startup (see
    /// `load_credential_id_index`). A hit is still checked against the execution's own
    /// identities before it counts.
    credential_id_index: HashMap<Vec<u8>, ClientIdentity>,
}

struct NodeBrowserState {
    node: Arc<tokio::sync::Mutex<NodeRPCServerInternal>>,
    nonces: Mutex<NonceBook>,
    sessions: BrowserSessions,
    sign_counts: Mutex<SignCounts>,
    rp_id_hash: [u8; 32],
    origin: String,
    audience: String,
}

/// Builds the coordinator-side browser methods (`browser_execution_status`, `browser_round`,
/// `browser_reserve_mask_indices`, `browser_submit_masked_inputs`, `browser_output_shares`,
/// `browser_bind_webauthn_identity`, `browser_bind_open_identity`), bound to the same shared
/// coordinator state the native mTLS transport uses.
///
/// A failure to load `browser.client_credential_id_dirs` is logged and leaves the index empty:
/// every bind still works by scanning the execution's identities.
pub(crate) fn coordinator_browser_methods(
    coordinator: Arc<tokio::sync::Mutex<CoordinatorRPCServerSharedBase>>,
    browser: &BrowserListener,
) -> Methods {
    let credential_id_index = match &browser.client_credential_id_dirs {
        Some((client_cert_dir, client_credential_id_dir)) => {
            match load_credential_id_index(client_cert_dir, client_credential_id_dir) {
                Ok(index) => index,
                Err(error) => {
                    tracing::warn!(
                        "failed to load the credential-ID index from {}: {error} - \
                         falling back to the identity scan for every bind",
                        client_credential_id_dir.display(),
                    );
                    HashMap::new()
                }
            }
        }
        None => HashMap::new(),
    };
    let state = Arc::new(CoordinatorBrowserState {
        coordinator,
        nonces: Mutex::new(NonceBook::default()),
        sessions: BrowserSessions::default(),
        sign_counts: Mutex::new(SignCounts::default()),
        rp_id_hash: Sha256::digest(browser.webauthn_rp_id.as_bytes()).into(),
        origin: format!("https://{}", browser.webauthn_rp_id),
        audience: browser.audience.clone(),
        credential_id_index,
    });
    let mut module = RpcModule::new(state);

    module
        .register_async_method::<RpcResult<BrowserExecutionStatus>, _, _>(
            "browser_execution_status",
            |params, state, _| async move {
                let call: BrowserCall = params.one()?;
                let (identity, _) = authenticate(
                    "browser_execution_status",
                    &call,
                    &state.audience,
                    &state.nonces,
                    &state.sessions,
                )
                .await?;
                browser_execution_status(
                    &*state.coordinator.lock().await,
                    call.execution_id,
                    &identity,
                )
            },
        )
        .expect("method name is unique");

    // Intentionally unauthenticated, unlike every other browser_* method here - it
    // returns only the coarse Round an execution is in, no per-client fields. Anyone who
    // already has the execution_id (e.g. from the vote link) learns no more from it than the
    // link already gives. Exists so a page with no bound identity of its own (e.g. the
    // operator's start page) can still tell when an execution it started has finished.
    module
        .register_async_method::<RpcResult<Round>, _, _>(
            "browser_round",
            |params, state, _| async move {
                let call: PublicRoundQuery = params.one()?;
                let coordinator = state.coordinator.lock().await;
                let execution = coordinator
                    .executions
                    .get(&call.execution_id)
                    .ok_or_else(not_registered)?;
                Ok(execution.round)
            },
        )
        .expect("method name is unique");

    module
        .register_async_method::<RpcResult<()>, _, _>(
            "browser_reserve_mask_indices",
            |params, state, _| async move {
                let call: BrowserCall = params.one()?;
                let (identity, _) = authenticate(
                    "browser_reserve_mask_indices",
                    &call,
                    &state.audience,
                    &state.nonces,
                    &state.sessions,
                )
                .await?;
                let indices: Vec<u64> = parse_body(&call.request.body)?;
                CoordinatorRPCBaseServer::reserve_mask_indices(
                    &CoordinatorRPCServerConnectionBase::new(state.coordinator.clone(), identity),
                    call.execution_id,
                    indices,
                )
                .await
            },
        )
        .expect("method name is unique");

    module
        .register_async_method::<RpcResult<()>, _, _>(
            "browser_submit_masked_inputs",
            |params, state, _| async move {
                let call: BrowserCall = params.one()?;
                let (identity, session_key) = authenticate(
                    "browser_submit_masked_inputs",
                    &call,
                    &state.audience,
                    &state.nonces,
                    &state.sessions,
                )
                .await?;
                let body: BrowserMaskedInputs = parse_body(&call.request.body)?;
                // WebCrypto signs `r || s`; submissions carry DER, as native clients sign them.
                let signature = Signature::from_slice(&body.signature)
                    .map_err(|_| rpc_error(BAD_BODY, "invalid P-256 signature"))?
                    .to_der()
                    .as_bytes()
                    .to_vec();
                CoordinatorRPCServerConnectionBase::new(state.coordinator.clone(), identity)
                    .submit_masked_inputs_signed(
                        call.execution_id,
                        body.first_index,
                        body.masked_inputs,
                        signature,
                        Some(session_key),
                    )
                    .await
            },
        )
        .expect("method name is unique");

    module
        .register_async_method::<RpcResult<Option<Vec<SealedOutputShares>>>, _, _>(
            "browser_output_shares",
            |params, state, _| async move {
                let call: BrowserCall = params.one()?;
                let (identity, _) = authenticate(
                    "browser_output_shares",
                    &call,
                    &state.audience,
                    &state.nonces,
                    &state.sessions,
                )
                .await?;
                browser_output_shares(
                    &*state.coordinator.lock().await,
                    call.execution_id,
                    &identity,
                )
            },
        )
        .expect("method name is unique");

    module
        .register_async_method::<RpcResult<BindingResponse>, _, _>(
            "browser_bind_webauthn_identity",
            |params, state, _| async move {
                let call: BindWebauthnIdentity = params.one()?;
                // The identities this execution pre-registered: a passkey binds only to one of
                // them, and only an assertion by that exact key verifies against it.
                let candidates = {
                    let coordinator = state.coordinator.lock().await;
                    let execution = coordinator
                        .executions
                        .get(&call.execution_id)
                        .ok_or_else(not_registered)?;
                    if !matches!(
                        execution.registration.request.admission,
                        AdmissionPolicy::PreRegistered { .. }
                    ) {
                        return Err(auth_error(
                            "this is an open-admission execution: bind with browser_bind_open_identity instead of a passkey",
                        ));
                    }
                    execution
                        .admissions
                        .identities()
                        .cloned()
                        .collect::<HashSet<_>>()
                };

                let challenge =
                    webauthn_bind_challenge(&call.ecdsa_public_key, &call.ecdh_public_key);
                // Fast path through the global index, re-checked against this execution's
                // identities; otherwise scan them.
                let indexed_match = (!call.credential_id.is_empty())
                    .then(|| state.credential_id_index.get(&call.credential_id))
                    .flatten()
                    .filter(|candidate| candidates.contains(*candidate))
                    .and_then(|candidate| {
                        verify_webauthn_assertion(
                            &call.assertion,
                            candidate,
                            &state.rp_id_hash,
                            &state.origin,
                            &challenge,
                        )
                        .ok()
                        .map(|sign_count| (candidate.clone(), sign_count))
                    });
                let (client_identity, sign_count) = match indexed_match {
                    Some(found) => found,
                    None => candidates
                        .iter()
                        .find_map(|candidate| {
                            verify_webauthn_assertion(
                                &call.assertion,
                                candidate,
                                &state.rp_id_hash,
                                &state.origin,
                                &challenge,
                            )
                            .ok()
                            .map(|sign_count| (candidate.clone(), sign_count))
                        })
                        .ok_or_else(|| {
                            auth_error(
                                "WebAuthn assertion did not match any identity pre-registered for this execution",
                            )
                        })?,
                };

                // Once the identity has submitted, a further ceremony could only serve to bind
                // keys that did not submit; refuse it rather than let it look accepted.
                {
                    let coordinator = state.coordinator.lock().await;
                    let execution = coordinator
                        .executions
                        .get(&call.execution_id)
                        .ok_or_else(not_registered)?;
                    if execution
                        .admissions
                        .slot_of(&client_identity)
                        .is_some_and(|slot| slot.submission.is_some())
                    {
                        return Err(auth_error(
                            "this identity has already submitted its input for this execution and cannot bind again",
                        ));
                    }
                }

                state
                    .sign_counts
                    .lock()
                    .await
                    .accept(&client_identity, sign_count)?;
                let client_admission = CoordinatorRPCBaseServer::associate_client(
                    &CoordinatorRPCServerConnectionBase::new(
                        state.coordinator.clone(),
                        client_identity.clone(),
                    ),
                    call.execution_id,
                    // The passkey's registration fixes the slot.
                    AssociationRequest {
                        slots: ClientSlotRange::ALL,
                        pool: ClientPool::Required,
                    },
                )
                .await?;
                let session_token = state
                    .sessions
                    .insert(
                        call.execution_id,
                        BrowserSession {
                            client_identity: client_identity.clone(),
                            ecdsa_public_key: call.ecdsa_public_key,
                            ecdh_public_key: call.ecdh_public_key,
                        },
                    )
                    .await;
                Ok(BindingResponse {
                    session_token,
                    client_identity,
                    client_admission: Some(client_admission),
                })
            },
        )
        .expect("method name is unique");

    // Open admission's browser counterpart of `associate_client`: the browser's session ECDSA
    // key becomes its identity and takes a client slot. The signature only shows the caller
    // holds the key it binds. Slot binding goes through `associate_client` itself, so it refuses
    // pre-registered executions, a taken or missing slot, a full table and a closed association
    // exactly as for a native client, and binding the last slot applies a held round transition.
    module
        .register_async_method::<RpcResult<BindingResponse>, _, _>(
            "browser_bind_open_identity",
            |params, state, _| async move {
                let call: BindOpenIdentity = params.one()?;
                let slots = call.client_slots.ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        jsonrpsee::types::ErrorCode::InvalidParams.code(),
                        "client_slots is required: the first and the last slot this client takes",
                        None::<()>,
                    )
                })?;
                let identity = verify_open_bind(
                    call.execution_id,
                    &call.ecdsa_public_key,
                    &call.ecdh_public_key,
                    &call.signature,
                )?;
                let client_admission = CoordinatorRPCBaseServer::associate_client(
                    &CoordinatorRPCServerConnectionBase::new(
                        state.coordinator.clone(),
                        identity.clone(),
                    ),
                    call.execution_id,
                    AssociationRequest {
                        slots,
                        pool: ClientPool::Required,
                    },
                )
                .await?;
                let session_token = state
                    .sessions
                    .insert(
                        call.execution_id,
                        BrowserSession {
                            client_identity: identity.clone(),
                            ecdsa_public_key: call.ecdsa_public_key,
                            ecdh_public_key: call.ecdh_public_key,
                        },
                    )
                    .await;
                Ok(BindingResponse {
                    session_token,
                    client_identity: identity,
                    client_admission: Some(client_admission),
                })
            },
        )
        .expect("method name is unique");

    module.into()
}

/// Builds the node-side browser methods (`browser_assigned_mask_shares`,
/// `browser_bind_webauthn_identity`, `browser_bind_open_identity`), bound to the same shared node
/// state the native mTLS transport uses. Every session they bind goes into `sessions`, which the
/// node's own coordinator client checks browser submissions and seals browser outputs against.
/// `browser.webauthn_rp_id` must be the value the coordinator's browser listener uses, and
/// `browser.audience` this node's own.
pub(crate) fn node_browser_methods(
    node: Arc<tokio::sync::Mutex<NodeRPCServerInternal>>,
    sessions: BrowserSessions,
    browser: &BrowserListener,
) -> Methods {
    let state = Arc::new(NodeBrowserState {
        node,
        nonces: Mutex::new(NonceBook::default()),
        sessions,
        sign_counts: Mutex::new(SignCounts::default()),
        rp_id_hash: Sha256::digest(browser.webauthn_rp_id.as_bytes()).into(),
        origin: format!("https://{}", browser.webauthn_rp_id),
        audience: browser.audience.clone(),
    });
    let mut module = RpcModule::new(state);

    module
        .register_async_method::<RpcResult<Option<Vec<AssignedMaskShare>>>, _, _>(
            "browser_assigned_mask_shares",
            |params, state, _| async move {
                let call: BrowserCall = params.one()?;
                let (identity, _) = authenticate(
                    "browser_assigned_mask_shares",
                    &call,
                    &state.audience,
                    &state.nonces,
                    &state.sessions,
                )
                .await?;
                let range: MaskRange = parse_body(&call.request.body)?;
                let execution = state
                    .node
                    .lock()
                    .await
                    .execution_state(call.execution_id)
                    .ok_or_else(not_registered)?;
                let result = execution
                    .lock()
                    .await
                    .assigned_mask_shares_for_client(&identity, range.start, range.count)
                    .map_err(|error| rpc_error(-32051, error.to_string()))?;
                Ok(result)
            },
        )
        .expect("method name is unique");

    module
        .register_async_method::<RpcResult<BindingResponse>, _, _>(
            "browser_bind_webauthn_identity",
            |params, state, _| async move {
                let call: BindWebauthnIdentityToNode = params.one()?;
                if state
                    .node
                    .lock()
                    .await
                    .execution_state(call.execution_id)
                    .is_none()
                {
                    return Err(not_registered());
                }
                let challenge =
                    webauthn_bind_challenge(&call.ecdsa_public_key, &call.ecdh_public_key);
                let sign_count = verify_webauthn_assertion(
                    &call.assertion,
                    &call.client_identity,
                    &state.rp_id_hash,
                    &state.origin,
                    &challenge,
                )
                .map_err(|_| {
                    auth_error("WebAuthn assertion did not verify against the claimed identity")
                })?;
                state
                    .sign_counts
                    .lock()
                    .await
                    .accept(&call.client_identity, sign_count)?;
                let session_token = state
                    .sessions
                    .insert(
                        call.execution_id,
                        BrowserSession {
                            client_identity: call.client_identity.clone(),
                            ecdsa_public_key: call.ecdsa_public_key,
                            ecdh_public_key: call.ecdh_public_key,
                        },
                    )
                    .await;
                Ok(BindingResponse {
                    session_token,
                    client_identity: call.client_identity,
                    client_admission: None,
                })
            },
        )
        .expect("method name is unique");

    // The node-side half of an open-admission browser bind. As for the WebAuthn bind above, no
    // roster is checked here: `browser_assigned_mask_shares` serves a client only the mask
    // shares assigned to its identity, and a submission is accepted only from a client the
    // agreed admission set names.
    module
        .register_async_method::<RpcResult<BindingResponse>, _, _>(
            "browser_bind_open_identity",
            |params, state, _| async move {
                let call: BindOpenIdentity = params.one()?;
                if state
                    .node
                    .lock()
                    .await
                    .execution_state(call.execution_id)
                    .is_none()
                {
                    return Err(not_registered());
                }
                let identity = verify_open_bind(
                    call.execution_id,
                    &call.ecdsa_public_key,
                    &call.ecdh_public_key,
                    &call.signature,
                )?;
                let session_token = state
                    .sessions
                    .insert(
                        call.execution_id,
                        BrowserSession {
                            client_identity: identity.clone(),
                            ecdsa_public_key: call.ecdsa_public_key,
                            ecdh_public_key: call.ecdh_public_key,
                        },
                    )
                    .await;
                Ok(BindingResponse {
                    session_token,
                    client_identity: identity,
                    client_admission: None,
                })
            },
        )
        .expect("method name is unique");

    module.into()
}

/// How many sealed output items make an output ready: `2t + 1`, at most `n`.
fn output_ready_items(coordinator: &CoordinatorRPCServerSharedBase) -> u64 {
    (2 * coordinator.t + 1).min(coordinator.n)
}

fn browser_execution_status(
    coordinator: &CoordinatorRPCServerSharedBase,
    execution_id: ExecutionId,
    client: &ClientIdentity,
) -> RpcResult<BrowserExecutionStatus> {
    let execution = coordinator
        .executions
        .get(&execution_id)
        .ok_or_else(not_registered)?;
    let slot = execution
        .admissions
        .slot_of(client)
        .ok_or_else(|| rpc_error(NOT_ADMITTED, "client is not admitted to this execution"))?;
    let input_indices = slot
        .admission
        .input_range
        .map(|range| (range.start..range.end()).collect::<Vec<_>>())
        .unwrap_or_default();

    let mut total_inputs = 0;
    let mut reserved_inputs = 0;
    let mut submitted_inputs = 0;
    let mut total_clients = 0;
    let mut submitted_clients = 0;
    for (index, spec) in execution
        .registration
        .request
        .client_slots
        .slots()
        .iter()
        .enumerate()
    {
        if spec.input_count == 0 {
            continue;
        }
        total_inputs += spec.input_count;
        total_clients += 1;
        if let Some(bound) = execution.admissions.slot(ClientIndex(index as u32)) {
            if bound.reserved {
                reserved_inputs += spec.input_count;
            }
            if bound.submission.is_some() {
                submitted_inputs += spec.input_count;
                submitted_clients += 1;
            }
        }
    }

    let output_items = execution
        .outputs
        .get(&slot.admission.client_index)
        .map_or(0, Vec::len) as u64;
    let receives_output = matches!(slot.admission.output_rights, OutputRights::Receive { .. });
    Ok(BrowserExecutionStatus {
        round: execution.round,
        registration_nonce: execution.registration_nonce,
        client_index: slot.admission.client_index.0,
        own_input_reserved: !input_indices.is_empty() && slot.reserved,
        own_input_submitted: !input_indices.is_empty() && slot.submission.is_some(),
        input_indices,
        total_inputs,
        reserved_inputs,
        submitted_inputs,
        total_clients,
        submitted_clients,
        output_items,
        output_ready: receives_output && output_items >= output_ready_items(coordinator),
    })
}

/// The client's sealed output items, one per node in arrival order, once `output_ready_items`
/// of them arrived; `None` before. The browser opens each with its session's encryption key,
/// checks each node's signature and reconstructs by node position, as a native client does.
fn browser_output_shares(
    coordinator: &CoordinatorRPCServerSharedBase,
    execution_id: ExecutionId,
    client: &ClientIdentity,
) -> RpcResult<Option<Vec<SealedOutputShares>>> {
    let execution = coordinator
        .executions
        .get(&execution_id)
        .ok_or_else(not_registered)?;
    let slot = execution
        .admissions
        .slot_of(client)
        .ok_or_else(|| rpc_error(NOT_ADMITTED, "client is not admitted to this execution"))?;
    if !matches!(slot.admission.output_rights, OutputRights::Receive { .. }) {
        return Err(rpc_error(NOT_ADMITTED, "client has no output rights"));
    }
    let items = execution
        .outputs
        .get(&slot.admission.client_index)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if (items.len() as u64) < output_ready_items(coordinator) {
        return Ok(None);
    }
    Ok(Some(items.iter().map(|item| (**item).clone()).collect()))
}

/// Verifies a `SignedBrowserRequest` and resolves it to the client identity and the session
/// signing key that made it.
///
/// `session_token` names one session of one execution; the request must be for that execution
/// and signed by that session's key, naming this server as its `audience`. A fabricated or unknown token is rejected before
/// `NonceBook::accept` is reached, so nothing here allocates nonce-tracking state for an
/// identity no bind accepted. The signed message covers `session_token` itself, so a captured
/// `{session_token, signature}` pair can't be replayed against a different request.
async fn authenticate(
    method: &str,
    call: &BrowserCall,
    audience: &str,
    nonces: &Mutex<NonceBook>,
    sessions: &BrowserSessions,
) -> RpcResult<(ClientIdentity, Vec<u8>)> {
    let nonce: [u8; 16] = call
        .request
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| auth_error("invalid nonce length"))?;
    let key = VerifyingKey::from_sec1_bytes(&call.request.public_key)
        .map_err(|_| auth_error("invalid P-256 public key"))?;
    let signature = Signature::from_slice(&call.request.signature)
        .map_err(|_| auth_error("invalid P-256 signature"))?;
    let message = authentication_message(
        method,
        call.execution_id,
        call.request.created,
        &nonce,
        &call.request.body,
        audience,
        &call.request.session_token,
    );
    key.verify(&message, &signature)
        .map_err(|_| auth_error("request signature did not verify"))?;

    let identity = {
        let table = sessions.0.lock().await;
        let (execution_id, session) = table
            .by_token
            .get(&call.request.session_token)
            .ok_or_else(|| auth_error("unknown or expired session token"))?;
        if *execution_id != call.execution_id {
            return Err(auth_error("session token was bound for another execution"));
        }
        if session.ecdsa_public_key != call.request.public_key {
            return Err(auth_error("session token is not bound to this signing key"));
        }
        session.client_identity.clone()
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    nonces.lock().await.accept(
        call.execution_id,
        &identity,
        call.request.created,
        nonce,
        now,
    )?;
    Ok((identity, call.request.public_key.clone()))
}

fn not_registered() -> ErrorObjectOwned {
    rpc_error(NOT_REGISTERED, "execution is not registered")
}

fn authentication_message(
    method: &str,
    execution_id: ExecutionId,
    created: u64,
    nonce: &[u8; 16],
    body: &[u8],
    audience: &str,
    session_token: &str,
) -> Vec<u8> {
    let body_hash = Sha256::digest(body);
    // Hashed to a fixed length: the token is whatever text a server handed the browser, so a
    // variable-length audience beside it would let that server shift the boundary between them.
    let audience_hash = Sha256::digest(audience.as_bytes());
    let mut message = Vec::with_capacity(
        AUTH_DOMAIN.len()
            + method.len()
            + execution_id.as_bytes().len()
            + body_hash.len()
            + audience_hash.len()
            + session_token.len()
            + 20,
    );
    message.extend_from_slice(AUTH_DOMAIN);
    message.push(0);
    message.extend_from_slice(method.as_bytes());
    message.push(0);
    message.extend_from_slice(execution_id.as_bytes());
    message.extend_from_slice(&created.to_le_bytes());
    message.extend_from_slice(nonce);
    message.extend_from_slice(&body_hash);
    message.extend_from_slice(&audience_hash);
    message.extend_from_slice(session_token.as_bytes());
    message
}

/// The challenge a WebAuthn bind ceremony's assertion must cover -
/// deliberately *not* a server-issued, per-attempt-random challenge (there
/// is no earlier round trip to issue one from: the bind RPC is a single
/// request). Instead it's derived from the exact ephemeral keys being
/// bound, so the assertion cryptographically commits to *those specific
/// keys* - without this, a captured assertion (e.g. an earlier legitimate
/// bind that somehow leaked) could be replayed alongside a *different*,
/// attacker-chosen key pair, binding the attacker's own keys to the
/// victim's identity. Public inputs, not secret ones - this only needs to
/// be unpredictable in the sense of "tied to this specific request," not
/// secret.
fn webauthn_bind_challenge(ecdsa_public_key: &[u8], ecdh_public_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"stoffel-browser-webauthn-bind-v1");
    hasher.update(ecdsa_public_key);
    hasher.update(ecdh_public_key);
    hasher.finalize().into()
}

/// Verifies one WebAuthn assertion against one candidate registered public
/// key. Deliberately minimal/hand-rolled rather than a full WebAuthn relying
/// party library: this coordinator only ever needs to verify the assertion
/// half of the ceremony (registration/attestation happens client-side, with
/// the result handed to the operator's registration endpoint - see the
/// design plan's §1), and only for ES256/P-256 credentials.
///
/// Returns the assertion's `signCount` on success - the caller checks it
/// against `SignCounts` (WebAuthn Level 3 §7.2 step 20's clone-detection
/// signal) before actually trusting the match.
fn verify_webauthn_assertion(
    assertion: &WebauthnAssertion,
    candidate_public_key: &[u8],
    expected_rp_id_hash: &[u8; 32],
    expected_origin: &str,
    expected_challenge: &[u8; 32],
) -> Result<u32, ()> {
    let client_data: serde_json::Value =
        serde_json::from_slice(&assertion.client_data_json).map_err(|_| ())?;
    if client_data.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err(());
    }
    if client_data.get("origin").and_then(|v| v.as_str()) != Some(expected_origin) {
        return Err(());
    }
    let challenge_b64 = client_data
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or(())?;
    let challenge = URL_SAFE_NO_PAD.decode(challenge_b64).map_err(|_| ())?;
    if challenge != expected_challenge {
        return Err(());
    }

    // authenticatorData layout (fixed, per the WebAuthn spec):
    // rpIdHash(32) || flags(1) || signCount(4) || ...(extensions, if any).
    if assertion.authenticator_data.len() < 37 {
        return Err(());
    }
    let rp_id_hash = &assertion.authenticator_data[0..32];
    if rp_id_hash != expected_rp_id_hash {
        return Err(());
    }
    let flags = assertion.authenticator_data[32];
    const USER_PRESENT: u8 = 0x01;
    const USER_VERIFIED: u8 = 0x04;
    if flags & USER_PRESENT == 0 || flags & USER_VERIFIED == 0 {
        return Err(());
    }
    let sign_count = u32::from_be_bytes(
        assertion.authenticator_data[33..37]
            .try_into()
            .expect("checked len() >= 37 above"),
    );

    // The assertion signs authenticatorData || SHA-256(clientDataJSON), with
    // a DER-encoded signature - both differ from this file's own raw-bytes/
    // raw-r||s conventions used elsewhere, since this half of the ceremony
    // is produced by the browser's WebAuthn implementation, not this
    // system's own signing code.
    let key = VerifyingKey::from_sec1_bytes(candidate_public_key).map_err(|_| ())?;
    let signature = Signature::from_der(&assertion.signature).map_err(|_| ())?;
    let client_data_hash = Sha256::digest(&assertion.client_data_json);
    let mut signed =
        Vec::with_capacity(assertion.authenticator_data.len() + client_data_hash.len());
    signed.extend_from_slice(&assertion.authenticator_data);
    signed.extend_from_slice(&client_data_hash);
    key.verify(&signed, &signature).map_err(|_| ())?;
    Ok(sign_count)
}

/// The message a browser signs with its session ECDSA key to bind that key as its own identity
/// in an open-admission execution (`browser_bind_open_identity`). It commits to the execution,
/// so a captured bind cannot be replayed to bind the same identity into a slot of another open
/// execution, and to both session keys, so it cannot be replayed with a different ECDH key to
/// redirect output encryption.
fn open_bind_challenge(
    execution_id: ExecutionId,
    ecdsa_public_key: &[u8],
    ecdh_public_key: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"stoffel-browser-open-bind-v1");
    hasher.update(execution_id.as_bytes());
    hasher.update(ecdsa_public_key);
    hasher.update(ecdh_public_key);
    hasher.finalize().into()
}

/// Checks an open-admission bind: `ecdsa_public_key` must be an uncompressed SEC1 P-256 point
/// (what WebCrypto's `exportKey("raw")` produces, and the only form a party accepts as a client
/// identity) and `signature` (raw `r || s`) must verify over `open_bind_challenge`. On success
/// that key is the client's identity. This proves only that the caller holds the key; open
/// admission does not authenticate who the caller is.
fn verify_open_bind(
    execution_id: ExecutionId,
    ecdsa_public_key: &[u8],
    ecdh_public_key: &[u8],
    signature: &[u8],
) -> RpcResult<ClientIdentity> {
    if ecdsa_public_key.len() != 65 || ecdsa_public_key[0] != 0x04 {
        return Err(auth_error(
            "the session key must be an uncompressed P-256 public key",
        ));
    }
    let key = VerifyingKey::from_sec1_bytes(ecdsa_public_key)
        .map_err(|_| auth_error("invalid P-256 public key"))?;
    let signature =
        Signature::from_slice(signature).map_err(|_| auth_error("invalid P-256 signature"))?;
    let challenge = open_bind_challenge(execution_id, ecdsa_public_key, ecdh_public_key);
    key.verify(&challenge, &signature)
        .map_err(|_| auth_error("bind signature did not verify against the session key"))?;
    Ok(ecdsa_public_key.to_vec())
}

fn parse_body<T: DeserializeOwned>(body: &[u8]) -> RpcResult<T> {
    serde_json::from_slice(body)
        .map_err(|error| rpc_error(BAD_BODY, format!("invalid signed request body: {error}")))
}

fn auth_error(message: impl Into<String>) -> ErrorObjectOwned {
    rpc_error(AUTH_ERROR, message)
}

fn rpc_error(code: i32, message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(code, message.into(), None::<()>)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    fn execution_id() -> ExecutionId {
        ExecutionId::from_bytes([7; 32])
    }

    const TEST_RP_ID: &str = "vote.example.com";
    const TEST_AUDIENCE: &str = "party1.example.com:31416";
    const TEST_ORIGIN: &str = "https://vote.example.com";

    fn test_rp_id_hash() -> [u8; 32] {
        Sha256::digest(TEST_RP_ID.as_bytes()).into()
    }

    /// Builds a well-formed, correctly-signed WebAuthn assertion for
    /// `signing_key`/`challenge`, with `user_present`/`user_verified` flags
    /// set - the shape `navigator.credentials.get()` would actually
    /// produce, so `verify_webauthn_assertion`'s happy path is exercised
    /// against something realistic rather than hand-waved bytes.
    fn make_assertion(signing_key: &SigningKey, challenge: &[u8; 32]) -> WebauthnAssertion {
        make_assertion_with_flags(signing_key, challenge, TEST_ORIGIN, true, true)
    }

    fn make_assertion_with_flags(
        signing_key: &SigningKey,
        challenge: &[u8; 32],
        origin: &str,
        user_present: bool,
        user_verified: bool,
    ) -> WebauthnAssertion {
        make_assertion_with_sign_count(
            signing_key,
            challenge,
            origin,
            user_present,
            user_verified,
            1,
        )
    }

    fn make_assertion_with_sign_count(
        signing_key: &SigningKey,
        challenge: &[u8; 32],
        origin: &str,
        user_present: bool,
        user_verified: bool,
        sign_count: u32,
    ) -> WebauthnAssertion {
        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(challenge),
            "origin": origin,
        })
        .to_string()
        .into_bytes();

        let mut authenticator_data = Vec::new();
        authenticator_data.extend_from_slice(&test_rp_id_hash());
        let mut flags = 0u8;
        if user_present {
            flags |= 0x01;
        }
        if user_verified {
            flags |= 0x04;
        }
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&sign_count.to_be_bytes());

        let client_data_hash = Sha256::digest(&client_data_json);
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&client_data_hash);
        let signature: Signature = signing_key.sign(&signed);

        WebauthnAssertion {
            authenticator_data,
            client_data_json,
            signature: signature.to_der().to_bytes().to_vec(),
        }
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32].into()).expect("valid scalar")
    }

    #[test]
    fn authentication_message_covers_created_nonce_and_session_token() {
        let base = authentication_message(
            "browser_round",
            execution_id(),
            TEST_CREATED,
            &test_nonce(1),
            b"body",
            TEST_AUDIENCE,
            "tok-a",
        );
        // Changing any one of created/nonce/session_token must change the
        // signed bytes - each is a real, distinct input the coordinator
        // checks, not decoration.
        assert_ne!(
            base,
            authentication_message(
                "browser_round",
                execution_id(),
                TEST_CREATED + 1,
                &test_nonce(1),
                b"body",
                TEST_AUDIENCE,
                "tok-a",
            )
        );
        assert_ne!(
            base,
            authentication_message(
                "browser_round",
                execution_id(),
                TEST_CREATED,
                &test_nonce(2),
                b"body",
                TEST_AUDIENCE,
                "tok-a",
            )
        );
        assert_ne!(
            base,
            authentication_message(
                "browser_round",
                execution_id(),
                TEST_CREATED,
                &test_nonce(1),
                b"body",
                TEST_AUDIENCE,
                "tok-b",
            )
        );
        let base_again = authentication_message(
            "browser_round",
            execution_id(),
            TEST_CREATED,
            &test_nonce(1),
            b"body",
            TEST_AUDIENCE,
            "tok-a",
        );
        assert_eq!(base, base_again);
        assert!(base.ends_with(b"tok-a"));
        // The layout a browser client builds: ... || sha256(body) || sha256(audience) || token.
        let mut tail = Sha256::digest(b"body").to_vec();
        tail.extend_from_slice(&Sha256::digest(TEST_AUDIENCE.as_bytes()));
        tail.extend_from_slice(b"tok-a");
        assert!(base.ends_with(&tail));
    }

    #[test]
    fn webauthn_bind_challenge_is_deterministic_and_key_specific() {
        let a = webauthn_bind_challenge(b"ecdsa-key-a", b"ecdh-key-a");
        let a_again = webauthn_bind_challenge(b"ecdsa-key-a", b"ecdh-key-a");
        let b = webauthn_bind_challenge(b"ecdsa-key-b", b"ecdh-key-a");
        assert_eq!(a, a_again);
        assert_ne!(a, b);
    }

    /// Creates two uniquely-named, empty temp directories - (cert_dir, credential_id_dir) -
    /// for `load_credential_id_index` tests. No `tempfile` crate dependency: a nanosecond
    /// timestamp under `std::env::temp_dir()` is unique enough for this file's own test run.
    fn temp_catalog_dirs(test_name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("stoffel-coord-test-{test_name}-{unique}"));
        let cert_dir = base.join("cert_dir");
        let credential_id_dir = base.join("credential_id_dir");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::create_dir_all(&credential_id_dir).unwrap();
        (cert_dir, credential_id_dir)
    }

    #[test]
    fn load_credential_id_index_builds_map_from_matching_cert_and_id_files() {
        let (cert_dir, credential_id_dir) = temp_catalog_dirs("builds-map");
        std::fs::write(cert_dir.join("alice.crt"), [0x04u8; 65]).unwrap();
        std::fs::write(credential_id_dir.join("alice.id"), b"alice-credential-id").unwrap();

        let index = load_credential_id_index(&cert_dir, &credential_id_dir).unwrap();

        assert_eq!(index.len(), 1);
        assert_eq!(
            index.get(b"alice-credential-id".as_slice()),
            Some(&vec![0x04u8; 65])
        );
    }

    #[test]
    fn load_credential_id_index_skips_id_files_with_no_matching_cert() {
        let (cert_dir, credential_id_dir) = temp_catalog_dirs("skips-unmatched");
        std::fs::write(credential_id_dir.join("alice.id"), b"alice-credential-id").unwrap();

        let index = load_credential_id_index(&cert_dir, &credential_id_dir).unwrap();

        assert!(index.is_empty());
    }

    #[test]
    fn load_credential_id_index_returns_empty_for_a_missing_directory() {
        let (cert_dir, credential_id_dir) = temp_catalog_dirs("missing-dir");
        std::fs::remove_dir(&credential_id_dir).unwrap();

        let index = load_credential_id_index(&cert_dir, &credential_id_dir).unwrap();

        assert!(index.is_empty());
    }

    #[test]
    fn verify_webauthn_assertion_accepts_a_well_formed_assertion() {
        let signing_key = test_signing_key();
        let public_key = VerifyingKey::from(&signing_key).to_sec1_bytes().to_vec();
        let challenge = webauthn_bind_challenge(b"ecdsa-pub", b"ecdh-pub");
        let assertion = make_assertion(&signing_key, &challenge);
        // make_assertion hardcodes signCount = 1 - confirms verify_webauthn_assertion
        // actually extracts and returns it, not just discards it.
        assert_eq!(
            verify_webauthn_assertion(
                &assertion,
                &public_key,
                &test_rp_id_hash(),
                TEST_ORIGIN,
                &challenge,
            ),
            Ok(1)
        );
    }

    #[test]
    fn sign_counts_accepts_the_first_bind_regardless_of_its_sign_count() {
        let mut sign_counts = SignCounts::default();
        let identity: ClientIdentity = vec![42];
        // Both the "authenticator never counts" case (0) and an ordinary
        // first use (nonzero) must go through - there's nothing to compare
        // against yet.
        sign_counts
            .accept(&identity, 0)
            .expect("first use, count 0");
        let mut fresh = SignCounts::default();
        fresh
            .accept(&identity, 5)
            .expect("first use, nonzero count");
    }

    #[test]
    fn sign_counts_accepts_a_strictly_increasing_count() {
        let mut sign_counts = SignCounts::default();
        let identity: ClientIdentity = vec![42];
        sign_counts.accept(&identity, 1).expect("first bind");
        sign_counts.accept(&identity, 2).expect("count increased");
        sign_counts
            .accept(&identity, 10)
            .expect("count increased again");
    }

    #[test]
    fn sign_counts_rejects_a_non_increasing_count_once_tracking_has_started() {
        let mut sign_counts = SignCounts::default();
        let identity: ClientIdentity = vec![42];
        sign_counts.accept(&identity, 5).expect("first bind");
        // Equal to the stored value - a cloned authenticator replaying the
        // same count, or a legitimate but stalled/malfunctioning one.
        assert!(sign_counts.accept(&identity, 5).is_err());
        // Less than the stored value - the clear clone-detection case from
        // the spec.
        assert!(sign_counts.accept(&identity, 3).is_err());
    }

    #[test]
    fn sign_counts_keeps_reporting_zero_as_not_suspicious_once_tracking_has_started() {
        // An authenticator that has always reported 0 (never increments)
        // must not be flagged just because it keeps reporting 0 - per spec,
        // the check only runs at all when at least one side is nonzero.
        let mut sign_counts = SignCounts::default();
        let identity: ClientIdentity = vec![42];
        sign_counts.accept(&identity, 0).expect("first use");
        sign_counts
            .accept(&identity, 0)
            .expect("still zero, still fine");
    }

    #[test]
    fn sign_counts_is_independent_per_identity() {
        let mut sign_counts = SignCounts::default();
        let a: ClientIdentity = vec![1];
        let b: ClientIdentity = vec![2];
        sign_counts.accept(&a, 5).expect("identity a, first bind");
        sign_counts
            .accept(&b, 1)
            .expect("identity b, unaffected by a's count");
        assert!(sign_counts.accept(&a, 1).is_err());
    }

    #[test]
    fn verify_webauthn_assertion_rejects_a_signature_from_a_different_key() {
        let signing_key = test_signing_key();
        let other_key = SigningKey::from_bytes(&[11u8; 32].into()).unwrap();
        let other_public_key = VerifyingKey::from(&other_key).to_sec1_bytes().to_vec();
        let challenge = webauthn_bind_challenge(b"ecdsa-pub", b"ecdh-pub");
        let assertion = make_assertion(&signing_key, &challenge);
        // Verifying against a candidate that did NOT produce this
        // assertion must fail - this is exactly what makes trying multiple
        // roster candidates in browser_bind_webauthn_identity safe: a wrong
        // candidate can never spuriously succeed.
        assert!(verify_webauthn_assertion(
            &assertion,
            &other_public_key,
            &test_rp_id_hash(),
            TEST_ORIGIN,
            &challenge,
        )
        .is_err());
    }

    #[test]
    fn verify_webauthn_assertion_rejects_a_mismatched_challenge() {
        let signing_key = test_signing_key();
        let public_key = VerifyingKey::from(&signing_key).to_sec1_bytes().to_vec();
        let bound_challenge = webauthn_bind_challenge(b"ecdsa-pub", b"ecdh-pub");
        let different_challenge = webauthn_bind_challenge(b"attacker-ecdsa", b"attacker-ecdh");
        // Simulates an attacker replaying a captured, otherwise-valid
        // assertion alongside their own choice of ephemeral keys - this is
        // exactly the substitution attack binding the challenge to the
        // specific submitted keys exists to prevent.
        let assertion = make_assertion(&signing_key, &bound_challenge);
        assert!(verify_webauthn_assertion(
            &assertion,
            &public_key,
            &test_rp_id_hash(),
            TEST_ORIGIN,
            &different_challenge,
        )
        .is_err());
    }

    #[test]
    fn verify_webauthn_assertion_rejects_wrong_rp_id_hash_wrong_origin_and_missing_flags() {
        let signing_key = test_signing_key();
        let public_key = VerifyingKey::from(&signing_key).to_sec1_bytes().to_vec();
        let challenge = webauthn_bind_challenge(b"ecdsa-pub", b"ecdh-pub");
        let wrong_rp_id_hash = Sha256::digest(b"attacker.example.com").into();

        let assertion = make_assertion(&signing_key, &challenge);
        assert!(verify_webauthn_assertion(
            &assertion,
            &public_key,
            &wrong_rp_id_hash,
            TEST_ORIGIN,
            &challenge,
        )
        .is_err());

        let wrong_origin_assertion = make_assertion_with_flags(
            &signing_key,
            &challenge,
            "https://attacker.example.com",
            true,
            true,
        );
        assert!(verify_webauthn_assertion(
            &wrong_origin_assertion,
            &public_key,
            &test_rp_id_hash(),
            TEST_ORIGIN,
            &challenge,
        )
        .is_err());

        let not_user_verified =
            make_assertion_with_flags(&signing_key, &challenge, TEST_ORIGIN, true, false);
        assert!(verify_webauthn_assertion(
            &not_user_verified,
            &public_key,
            &test_rp_id_hash(),
            TEST_ORIGIN,
            &challenge,
        )
        .is_err());
    }

    /// A fixed `created` timestamp for tests that don't care about the
    /// freshness window itself - far enough from 0 that `now - created`
    /// arithmetic in `NonceBook` never underflows in a test's own fixed
    /// `now`.
    const TEST_CREATED: u64 = 1_700_000_000;

    fn test_nonce(byte: u8) -> [u8; 16] {
        [byte; 16]
    }

    /// For tests that go through `authenticate` itself - unlike `NonceBook`
    /// tests (which pass their own fixed `now`), `authenticate` checks
    /// `created` against the real wall clock, so these need a `created`
    /// value actually close to it.
    fn current_unix_time() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn request_nonces_are_independent_between_executions() {
        let identity = vec![20];
        let first = ExecutionId::from_bytes([1; 32]);
        let second = ExecutionId::from_bytes([2; 32]);
        let mut nonces = NonceBook::default();

        nonces
            .accept(first, &identity, TEST_CREATED, test_nonce(1), TEST_CREATED)
            .expect("first request");
        nonces
            .accept(second, &identity, TEST_CREATED, test_nonce(1), TEST_CREATED)
            .expect("same nonce in a different execution");
        assert!(nonces
            .accept(first, &identity, TEST_CREATED, test_nonce(1), TEST_CREATED)
            .is_err());
        nonces
            .accept(first, &identity, TEST_CREATED, test_nonce(2), TEST_CREATED)
            .expect("a different nonce, same execution and identity");
    }

    #[test]
    fn nonce_book_rejects_a_replayed_nonce_within_the_window() {
        let identity = vec![20];
        let execution = execution_id();
        let mut nonces = NonceBook::default();

        nonces
            .accept(
                execution,
                &identity,
                TEST_CREATED,
                test_nonce(1),
                TEST_CREATED,
            )
            .expect("first use of this nonce");
        assert!(nonces
            .accept(
                execution,
                &identity,
                TEST_CREATED,
                test_nonce(1),
                TEST_CREATED + 5
            )
            .is_err());
    }

    #[test]
    fn nonce_book_accepts_two_distinct_nonces_sharing_the_same_created_timestamp() {
        // `created` is second-resolution only, by design (matches RFC 9421) -
        // distinct legitimate requests routinely share a value, so `nonce`
        // (not `created`) must be what actually distinguishes them.
        let identity = vec![20];
        let execution = execution_id();
        let mut nonces = NonceBook::default();

        nonces
            .accept(
                execution,
                &identity,
                TEST_CREATED,
                test_nonce(1),
                TEST_CREATED,
            )
            .expect("first nonce");
        nonces
            .accept(
                execution,
                &identity,
                TEST_CREATED,
                test_nonce(2),
                TEST_CREATED,
            )
            .expect("second, distinct nonce with the same created timestamp");
    }

    #[test]
    fn nonce_book_rejects_a_created_timestamp_outside_the_window() {
        let identity = vec![20];
        let execution = execution_id();
        let mut nonces = NonceBook::default();

        let now = TEST_CREATED + 1000;
        assert!(nonces
            .accept(execution, &identity, TEST_CREATED, test_nonce(1), now) // too old
            .is_err());
        assert!(nonces
            .accept(
                execution,
                &identity,
                now + 1000,
                test_nonce(2),
                TEST_CREATED
            ) // too far in the future
            .is_err());
    }

    #[test]
    fn nonce_book_evicts_expired_entries() {
        let identity = vec![20];
        let execution = execution_id();
        let mut nonces = NonceBook::default();

        nonces
            .accept(
                execution,
                &identity,
                TEST_CREATED,
                test_nonce(1),
                TEST_CREATED,
            )
            .expect("first use of this nonce");
        // Well past the window - the earlier entry should have aged out, so
        // the *same* nonce is accepted again as a fresh request rather than
        // rejected as a replay.
        let later = TEST_CREATED + NONCE_WINDOW_SECONDS * 3;
        nonces
            .accept(execution, &identity, later, test_nonce(1), later)
            .expect("nonce reused only after its window has fully elapsed");
    }

    // ---- Sessions and requests ----

    /// An uncompressed SEC1 public key, the form WebCrypto's `exportKey("raw")` produces.
    fn uncompressed_public_key(signing_key: &SigningKey) -> Vec<u8> {
        VerifyingKey::from(signing_key)
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    fn session(identity: &[u8], ecdsa: &[u8], ecdh: &[u8]) -> BrowserSession {
        BrowserSession {
            client_identity: identity.to_vec(),
            ecdsa_public_key: ecdsa.to_vec(),
            ecdh_public_key: ecdh.to_vec(),
        }
    }

    /// A `BrowserCall` for `method` to the server `TEST_AUDIENCE`, signed by `key` the way the
    /// browser client signs it.
    fn signed_call(
        method: &str,
        execution_id: ExecutionId,
        key: &SigningKey,
        session_token: &str,
        body: &serde_json::Value,
    ) -> serde_json::Value {
        signed_call_to(
            TEST_AUDIENCE,
            method,
            execution_id,
            key,
            session_token,
            body,
        )
    }

    fn signed_call_to(
        audience: &str,
        method: &str,
        execution_id: ExecutionId,
        key: &SigningKey,
        session_token: &str,
        body: &serde_json::Value,
    ) -> serde_json::Value {
        let body = serde_json::to_vec(body).unwrap();
        let created = current_unix_time();
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let message = authentication_message(
            method,
            execution_id,
            created,
            &nonce,
            &body,
            audience,
            session_token,
        );
        let signature: Signature = key.sign(&message);
        serde_json::json!({
            "execution_id": execution_id,
            "request": {
                "public_key": uncompressed_public_key(key),
                "created": created,
                "nonce": nonce.to_vec(),
                "signature": signature.to_bytes().to_vec(),
                "body": body,
                "session_token": session_token,
            },
        })
    }

    #[tokio::test]
    async fn authenticate_resolves_the_bound_identity_and_session_key() {
        let key = test_signing_key();
        let sessions = BrowserSessions::default();
        let token = sessions
            .insert(
                execution_id(),
                session(&[42], &uncompressed_public_key(&key), &[7]),
            )
            .await;
        let call: BrowserCall = serde_json::from_value(signed_call(
            "browser_round",
            execution_id(),
            &key,
            &token,
            &serde_json::json!(null),
        ))
        .unwrap();
        let nonces = Mutex::new(NonceBook::default());
        let (identity, session_key) =
            authenticate("browser_round", &call, TEST_AUDIENCE, &nonces, &sessions)
                .await
                .expect("valid session-bound request");
        assert_eq!(identity, vec![42]);
        assert_eq!(session_key, uncompressed_public_key(&key));
        assert!(
            authenticate("browser_round", &call, TEST_AUDIENCE, &nonces, &sessions)
                .await
                .is_err(),
            "the same request again is a replay"
        );
    }

    #[tokio::test]
    async fn authenticate_rejects_another_key_another_execution_and_unknown_tokens() {
        let key = test_signing_key();
        let attacker = SigningKey::from_bytes(&[13u8; 32].into()).unwrap();
        let sessions = BrowserSessions::default();
        let token = sessions
            .insert(
                execution_id(),
                session(&[42], &uncompressed_public_key(&key), &[7]),
            )
            .await;
        let nonces = Mutex::new(NonceBook::default());
        let body = serde_json::json!(null);

        for (label, call) in [
            (
                "a key the token is not bound to",
                signed_call("browser_round", execution_id(), &attacker, &token, &body),
            ),
            (
                "another execution",
                signed_call(
                    "browser_round",
                    ExecutionId::from_bytes([8; 32]),
                    &key,
                    &token,
                    &body,
                ),
            ),
            (
                "an unknown token",
                signed_call("browser_round", execution_id(), &key, "fabricated", &body),
            ),
        ] {
            let call: BrowserCall = serde_json::from_value(call).unwrap();
            assert!(
                authenticate("browser_round", &call, TEST_AUDIENCE, &nonces, &sessions)
                    .await
                    .is_err(),
                "{label} must be refused"
            );
        }

        let mut short_nonce: BrowserCall = serde_json::from_value(signed_call(
            "browser_round",
            execution_id(),
            &key,
            &token,
            &body,
        ))
        .unwrap();
        short_nonce.request.nonce = vec![1, 2, 3];
        assert!(authenticate(
            "browser_round",
            &short_nonce,
            TEST_AUDIENCE,
            &nonces,
            &sessions
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn sessions_pin_the_submitting_key_and_are_scoped_per_execution() {
        let sessions = BrowserSessions::default();
        let other_execution = ExecutionId::from_bytes([8; 32]);
        sessions
            .insert(execution_id(), session(&[1], b"ecdsa-a", b"ecdh-a"))
            .await;
        sessions
            .insert(execution_id(), session(&[1], b"ecdsa-b", b"ecdh-b"))
            .await;
        sessions
            .insert(other_execution, session(&[1], b"ecdsa-c", b"ecdh-c"))
            .await;

        assert!(
            sessions
                .is_bound(execution_id(), &vec![1], b"ecdsa-a")
                .await
        );
        assert!(
            !sessions
                .is_bound(execution_id(), &vec![1], b"ecdsa-c")
                .await
        );
        assert!(
            !sessions
                .is_bound(execution_id(), &vec![2], b"ecdsa-a")
                .await
        );
        assert_eq!(
            sessions.output_key(execution_id(), &vec![1]).await,
            Some(b"ecdh-b".to_vec()),
            "before any submission, the session bound last"
        );
        assert_eq!(
            sessions.output_key(other_execution, &vec![1]).await,
            Some(b"ecdh-c".to_vec())
        );

        sessions
            .pin_submitting_session(execution_id(), &vec![1], b"ecdsa-a")
            .await;
        sessions
            .insert(execution_id(), session(&[1], b"ecdsa-d", b"ecdh-d"))
            .await;
        assert_eq!(
            sessions.output_key(execution_id(), &vec![1]).await,
            Some(b"ecdh-a".to_vec()),
            "a later bind cannot move the submitting session's output key"
        );
        sessions
            .pin_submitting_session(execution_id(), &vec![1], b"never-bound")
            .await;
        assert_eq!(
            sessions.output_key(execution_id(), &vec![1]).await,
            Some(b"ecdh-a".to_vec())
        );
        assert_eq!(sessions.output_key(execution_id(), &vec![2]).await, None);

        sessions.forget_execution(execution_id()).await;
        assert!(
            !sessions
                .is_bound(execution_id(), &vec![1], b"ecdsa-a")
                .await
        );
        assert!(
            sessions
                .is_bound(other_execution, &vec![1], b"ecdsa-c")
                .await
        );
    }

    #[tokio::test]
    async fn sessions_per_client_are_bounded_but_keep_the_submitting_one() {
        let sessions = BrowserSessions::default();
        sessions
            .insert(execution_id(), session(&[1], b"first", b"ecdh-first"))
            .await;
        sessions
            .pin_submitting_session(execution_id(), &vec![1], b"first")
            .await;
        for index in 0..2 * MAX_SESSIONS_PER_CLIENT {
            sessions
                .insert(
                    execution_id(),
                    session(&[1], format!("key-{index}").as_bytes(), b"ecdh"),
                )
                .await;
        }
        let table = sessions.0.lock().await;
        let client = &table.by_client[&(execution_id(), vec![1])];
        assert_eq!(client.sessions.len(), MAX_SESSIONS_PER_CLIENT);
        assert!(client
            .sessions
            .iter()
            .any(|session| session.ecdsa_public_key == b"first"));
        assert_eq!(
            table.by_token.len(),
            MAX_SESSIONS_PER_CLIENT,
            "a forgotten session's token stops working"
        );
    }

    // ---- The coordinator's browser methods ----

    use crate::{ExecutionRequest, WireBytes};
    use stoffel_mpc_coordinator_shared::{
        masked_inputs_signing_bytes, self_signed_certs, verify_identity_signature, ClientSlotSpec,
        ClientSlotTable, ExecutionDeadlines, NodeCertificateDer, NodeRoster, PreRegisteredClient,
        SpkiDer, UnixSeconds,
    };

    fn browser_listener() -> BrowserListener {
        BrowserListener {
            addr: "127.0.0.1".to_string(),
            port: 0,
            cert_chain_pem: Vec::new(),
            key_pem: Vec::new(),
            webauthn_rp_id: TEST_RP_ID.to_string(),
            audience: TEST_AUDIENCE.to_string(),
            client_credential_id_dirs: None,
            limits: RpcServerLimits::default(),
        }
    }

    fn voter_slots(count: usize) -> Vec<ClientSlotSpec> {
        vec![
            ClientSlotSpec {
                input_count: 1,
                output_count: 1,
            };
            count
        ]
    }

    /// A coordinator over a four-node (`t = 1`) roster serving one execution under `admission`.
    fn coordinator(
        slots: Vec<ClientSlotSpec>,
        admission: AdmissionPolicy,
    ) -> Arc<Mutex<CoordinatorRPCServerSharedBase>> {
        let nodes = (0..4)
            .map(|_| {
                NodeCertificateDer::from_der(self_signed_certs::server_cert().cert.der().to_vec())
            })
            .collect();
        let served = self_signed_certs::server_cert();
        let mut state = CoordinatorRPCServerSharedBase::new(
            NodeRoster::new(1, nodes).unwrap(),
            SpkiDer::from_certificate_der(served.cert.der()).unwrap(),
        );
        let now = UnixSeconds::now().0;
        let deadlines = matches!(admission, AdmissionPolicy::Open).then_some(ExecutionDeadlines {
            association: UnixSeconds(now + 600),
            input: UnixSeconds(now + 1200),
        });
        state
            .register_execution_at(
                execution_id(),
                ExecutionRequest {
                    direct_inputs: None,
                    storage: None,
                    optional_clients: None,
                    program_hash: [1; 32],
                    entry: "main".to_string(),
                    client_slots: ClientSlotTable::new(slots),
                    admission,
                    deadlines,
                },
            )
            .unwrap();
        Arc::new(Mutex::new(state))
    }

    /// A valid client identity other than the test's own keys.
    fn other_identity() -> Vec<u8> {
        uncompressed_public_key(&SigningKey::from_bytes(&[31u8; 32].into()).unwrap())
    }

    fn pre_registered(identities: &[Vec<u8>]) -> AdmissionPolicy {
        AdmissionPolicy::PreRegistered {
            clients: identities
                .iter()
                .enumerate()
                .map(|(slot, identity)| PreRegisteredClient {
                    pool: Default::default(),
                    identity: identity.clone(),
                    client_slot: ClientIndex(slot as u32),
                })
                .collect(),
        }
    }

    fn webauthn_bind_params(
        passkey: &SigningKey,
        session: &SigningKey,
        ecdh_public_key: &[u8],
    ) -> serde_json::Value {
        let ecdsa_public_key = uncompressed_public_key(session);
        let challenge = webauthn_bind_challenge(&ecdsa_public_key, ecdh_public_key);
        let assertion = make_assertion(passkey, &challenge);
        serde_json::json!({
            "execution_id": execution_id(),
            "assertion": {
                "authenticator_data": assertion.authenticator_data,
                "client_data_json": assertion.client_data_json,
                "signature": assertion.signature,
            },
            "ecdsa_public_key": ecdsa_public_key,
            "ecdh_public_key": ecdh_public_key,
        })
    }

    /// `browser_bind_open_identity` params, signed the way the browser client signs them.
    fn open_bind_params(
        signing_key: &SigningKey,
        ecdh_public_key: &[u8],
        client_slots: Option<ClientSlotRange>,
    ) -> serde_json::Value {
        let ecdsa_public_key = uncompressed_public_key(signing_key);
        let challenge = open_bind_challenge(execution_id(), &ecdsa_public_key, ecdh_public_key);
        let signature: Signature = signing_key.sign(&challenge);
        serde_json::json!({
            "execution_id": execution_id(),
            "ecdsa_public_key": ecdsa_public_key,
            "ecdh_public_key": ecdh_public_key,
            "signature": signature.to_bytes().to_vec(),
            "client_slots": client_slots,
        })
    }

    async fn call(
        methods: &Methods,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, jsonrpsee::server::MethodsError> {
        methods.call(method, (params,)).await
    }

    #[tokio::test]
    async fn webauthn_bind_associates_a_pre_registered_passkey() {
        let passkey = test_signing_key();
        let identity = uncompressed_public_key(&passkey);
        let shared = coordinator(
            voter_slots(2),
            pre_registered(&[other_identity(), identity.clone()]),
        );
        let methods = coordinator_browser_methods(shared.clone(), &browser_listener());
        let session_key = SigningKey::from_bytes(&[21u8; 32].into()).unwrap();

        let response = call(
            &methods,
            "browser_bind_webauthn_identity",
            webauthn_bind_params(&passkey, &session_key, b"ecdh"),
        )
        .await
        .expect("a pre-registered passkey binds");
        let client_identity: Vec<u8> =
            serde_json::from_value(response["client_identity"].clone()).unwrap();
        assert_eq!(client_identity, identity);
        assert_eq!(response["client_admission"]["client_index"], 1);

        let token = response["session_token"].as_str().unwrap();
        let status = call(
            &methods,
            "browser_execution_status",
            signed_call(
                "browser_execution_status",
                execution_id(),
                &session_key,
                token,
                &serde_json::json!(null),
            ),
        )
        .await
        .expect("the bound session reads its status");
        assert_eq!(status["client_index"], 1);
        assert_eq!(status["input_indices"], serde_json::json!([1]));
        assert_eq!(status["total_inputs"], 2);
        assert_eq!(status["output_ready"], false);
    }

    #[tokio::test]
    async fn webauthn_bind_refuses_an_unregistered_passkey_and_an_open_execution() {
        let passkey = test_signing_key();
        let session_key = SigningKey::from_bytes(&[21u8; 32].into()).unwrap();

        let shared = coordinator(voter_slots(1), pre_registered(&[other_identity()]));
        let methods = coordinator_browser_methods(shared, &browser_listener());
        assert!(call(
            &methods,
            "browser_bind_webauthn_identity",
            webauthn_bind_params(&passkey, &session_key, b"ecdh"),
        )
        .await
        .is_err());

        let open = coordinator(voter_slots(1), AdmissionPolicy::Open);
        let methods = coordinator_browser_methods(open, &browser_listener());
        let error = call(
            &methods,
            "browser_bind_webauthn_identity",
            webauthn_bind_params(&passkey, &session_key, b"ecdh"),
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("browser_bind_open_identity"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn open_bind_makes_the_session_key_the_identity_of_a_free_slot() {
        let shared = coordinator(voter_slots(2), AdmissionPolicy::Open);
        let methods = coordinator_browser_methods(shared.clone(), &browser_listener());
        let voter = test_signing_key();

        let response = call(
            &methods,
            "browser_bind_open_identity",
            open_bind_params(&voter, b"ecdh-a", Some(ClientSlotRange::ALL)),
        )
        .await
        .expect("a browser binds a free slot of an open execution");
        let client_identity: Vec<u8> =
            serde_json::from_value(response["client_identity"].clone()).unwrap();
        assert_eq!(client_identity, uncompressed_public_key(&voter));
        assert_eq!(response["client_admission"]["client_index"], 0);

        let again = call(
            &methods,
            "browser_bind_open_identity",
            open_bind_params(&voter, b"ecdh-a", Some(ClientSlotRange::ALL)),
        )
        .await
        .expect("binding again is idempotent");
        assert_eq!(again["client_admission"]["client_index"], 0);
        assert!(shared.lock().await.executions[&execution_id()]
            .admissions
            .slot_of(&client_identity)
            .is_some());
    }

    #[tokio::test]
    async fn open_bind_refuses_bad_binds_and_pre_registered_executions() {
        let voter = test_signing_key();
        let shared = coordinator(voter_slots(1), AdmissionPolicy::Open);
        let methods = coordinator_browser_methods(shared, &browser_listener());

        assert!(
            call(
                &methods,
                "browser_bind_open_identity",
                open_bind_params(&voter, b"ecdh", None),
            )
            .await
            .is_err(),
            "a browser has to say which slots it can use"
        );

        let mut bad_signature = open_bind_params(&voter, b"ecdh", Some(ClientSlotRange::ALL));
        bad_signature["ecdh_public_key"] = serde_json::json!(b"other-ecdh".to_vec());
        assert!(call(&methods, "browser_bind_open_identity", bad_signature)
            .await
            .is_err());

        let mut compressed = open_bind_params(&voter, b"ecdh", Some(ClientSlotRange::ALL));
        compressed["ecdsa_public_key"] = serde_json::json!(VerifyingKey::from(&voter)
            .to_encoded_point(true)
            .as_bytes()
            .to_vec());
        assert!(call(&methods, "browser_bind_open_identity", compressed)
            .await
            .is_err());

        let pre = coordinator(voter_slots(1), pre_registered(&[other_identity()]));
        let methods = coordinator_browser_methods(pre, &browser_listener());
        assert!(call(
            &methods,
            "browser_bind_open_identity",
            open_bind_params(&voter, b"ecdh", Some(ClientSlotRange::ALL)),
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn a_browser_reserves_and_submits_its_range_signed_by_its_session_key() {
        let shared = coordinator(voter_slots(1), AdmissionPolicy::Open);
        let methods = coordinator_browser_methods(shared.clone(), &browser_listener());
        let voter = test_signing_key();
        let session_key = uncompressed_public_key(&voter);
        let response = call(
            &methods,
            "browser_bind_open_identity",
            open_bind_params(&voter, b"ecdh", Some(ClientSlotRange::ALL)),
        )
        .await
        .unwrap();
        let token = response["session_token"].as_str().unwrap().to_string();

        shared
            .lock()
            .await
            .executions
            .get_mut(&execution_id())
            .unwrap()
            .round = Round::InputMaskReservation;
        call(
            &methods,
            "browser_reserve_mask_indices",
            signed_call(
                "browser_reserve_mask_indices",
                execution_id(),
                &voter,
                &token,
                &serde_json::json!([0]),
            ),
        )
        .await
        .expect("the browser reserves its admitted range");

        let nonce = {
            let mut coordinator = shared.lock().await;
            let execution = coordinator.executions.get_mut(&execution_id()).unwrap();
            execution.round = Round::InputCollection;
            execution.registration_nonce
        };
        let inputs = vec![WireBytes(vec![5, 6, 7])];
        let signing_bytes =
            masked_inputs_signing_bytes(execution_id(), nonce, ClientIndex(0), 0, &inputs);
        let signature: Signature = voter.sign(&signing_bytes);
        call(
            &methods,
            "browser_submit_masked_inputs",
            signed_call(
                "browser_submit_masked_inputs",
                execution_id(),
                &voter,
                &token,
                &serde_json::json!({
                    "first_index": 0,
                    "masked_inputs": inputs,
                    "signature": signature.to_bytes().to_vec(),
                }),
            ),
        )
        .await
        .expect("the browser submits its range");

        let coordinator = shared.lock().await;
        let submission = coordinator.executions[&execution_id()]
            .admissions
            .slot_of(&session_key)
            .and_then(|slot| slot.submission.clone())
            .expect("the submission is recorded");
        assert_eq!(
            submission.session_key.as_deref(),
            Some(session_key.as_slice())
        );
        assert_eq!(submission.masked_inputs, inputs);
        verify_identity_signature(&session_key, &signing_bytes, &submission.signature)
            .expect("the recorded signature is DER and verifies under the session key");
    }

    #[tokio::test]
    async fn a_bad_session_signature_over_the_inputs_is_refused() {
        let shared = coordinator(voter_slots(1), AdmissionPolicy::Open);
        let methods = coordinator_browser_methods(shared.clone(), &browser_listener());
        let voter = test_signing_key();
        let response = call(
            &methods,
            "browser_bind_open_identity",
            open_bind_params(&voter, b"ecdh", Some(ClientSlotRange::ALL)),
        )
        .await
        .unwrap();
        let token = response["session_token"].as_str().unwrap().to_string();
        shared
            .lock()
            .await
            .executions
            .get_mut(&execution_id())
            .unwrap()
            .round = Round::InputMaskReservation;
        call(
            &methods,
            "browser_reserve_mask_indices",
            signed_call(
                "browser_reserve_mask_indices",
                execution_id(),
                &voter,
                &token,
                &serde_json::json!([0]),
            ),
        )
        .await
        .unwrap();
        shared
            .lock()
            .await
            .executions
            .get_mut(&execution_id())
            .unwrap()
            .round = Round::InputCollection;

        // Signed over other bytes than masked_inputs_signing_bytes.
        let signature: Signature = voter.sign(b"not the signing bytes");
        assert!(call(
            &methods,
            "browser_submit_masked_inputs",
            signed_call(
                "browser_submit_masked_inputs",
                execution_id(),
                &voter,
                &token,
                &serde_json::json!({
                    "first_index": 0,
                    "masked_inputs": [WireBytes(vec![1])],
                    "signature": signature.to_bytes().to_vec(),
                }),
            ),
        )
        .await
        .is_err());
    }

    // ---- The nodes' browser methods ----

    #[tokio::test]
    async fn node_binds_record_execution_scoped_sessions_the_node_verifies_itself() {
        let node = Arc::new(Mutex::new(NodeRPCServerInternal::new()));
        let sessions = BrowserSessions::default();
        let methods = node_browser_methods(node.clone(), sessions.clone(), &browser_listener());
        let voter = test_signing_key();
        let passkey = SigningKey::from_bytes(&[23u8; 32].into()).unwrap();
        let passkey_identity = uncompressed_public_key(&passkey);

        let mut webauthn = webauthn_bind_params(&passkey, &voter, b"ecdh-webauthn");
        webauthn["client_identity"] = serde_json::json!(passkey_identity);
        let error = call(&methods, "browser_bind_webauthn_identity", webauthn.clone())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not registered"), "{error}");
        assert!(call(
            &methods,
            "browser_bind_open_identity",
            open_bind_params(&voter, b"ecdh-open", None),
        )
        .await
        .is_err());

        node.lock()
            .await
            .register_execution(execution_id())
            .unwrap();
        call(&methods, "browser_bind_webauthn_identity", webauthn.clone())
            .await
            .expect("the passkey's assertion binds the session on the node");
        assert!(
            sessions
                .is_bound(
                    execution_id(),
                    &passkey_identity,
                    &uncompressed_public_key(&voter)
                )
                .await
        );
        assert_eq!(
            sessions.output_key(execution_id(), &passkey_identity).await,
            Some(b"ecdh-webauthn".to_vec())
        );

        let mut forged = webauthn;
        forged["client_identity"] = serde_json::json!(vec![0x04; 65]);
        assert!(call(&methods, "browser_bind_webauthn_identity", forged)
            .await
            .is_err());

        call(
            &methods,
            "browser_bind_open_identity",
            open_bind_params(&voter, b"ecdh-open", None),
        )
        .await
        .expect("an open bind on the node");
        let open_identity = uncompressed_public_key(&voter);
        assert!(
            sessions
                .is_bound(execution_id(), &open_identity, &open_identity)
                .await
        );
    }

    /// STO-977: a malicious node relays the browser's bind to an honest node, returns the honest
    /// node's token as its own, and forwards the mask request the browser then signs.
    #[tokio::test]
    async fn a_node_refuses_a_request_relayed_by_the_node_it_was_signed_for() {
        let voter = test_signing_key();
        let identity = uncompressed_public_key(&voter);
        let node = Arc::new(Mutex::new(NodeRPCServerInternal::new()));
        node.lock()
            .await
            .register_execution(execution_id())
            .unwrap();
        let honest = node_browser_methods(
            node.clone(),
            BrowserSessions::default(),
            &browser_listener(),
        );

        let relayed_bind = call(
            &honest,
            "browser_bind_open_identity",
            open_bind_params(&voter, b"ecdh", Some(ClientSlotRange::ALL)),
        )
        .await
        .expect("a bind names no server, so relaying it succeeds");
        assert_eq!(relayed_bind["client_identity"], serde_json::json!(identity));
        let honest_token = relayed_bind["session_token"].as_str().unwrap();
        let ask = |audience: &str| {
            signed_call_to(
                audience,
                "browser_assigned_mask_shares",
                execution_id(),
                &voter,
                honest_token,
                &serde_json::json!({"start": 0, "count": 1}),
            )
        };

        let error = call(
            &honest,
            "browser_assigned_mask_shares",
            ask("malicious.example.com:31416"),
        )
        .await
        .expect_err("the browser signed this request for another node");
        assert!(error.to_string().contains("signature"), "{error}");

        // The same request addressed to this node is served, so only the audience decided.
        call(&honest, "browser_assigned_mask_shares", ask(TEST_AUDIENCE))
            .await
            .expect("a request for this node");
    }

    #[test]
    fn an_audience_is_exactly_what_a_browser_url_gives() {
        for audience in [
            "party0.example.com",
            "party0.example.com:31416",
            "127.0.0.1:31416",
            "[::1]:31416",
        ] {
            check_audience(audience).unwrap();
        }
        for audience in [
            "",
            "Party0.example.com",
            "party0.example.com:443",
            "wss://party0.example.com",
            "party0.example.com/path",
            "user@party0.example.com",
        ] {
            assert!(check_audience(audience).is_err(), "{audience:?}");
        }
    }
}
