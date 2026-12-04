use clap::{Parser, ValueEnum};
use std::collections::HashMap;
use std::fs;
use stoffel_mpc_coordinator_off_chain::tests::fake_coord::HoneyBadgerCoordinatorConnection;
use stoffel_mpc_coordinator_off_chain::{
    ClientIdentity, ClientSlotSpec, CoordinatorRPCServerSharedBase, ExecutionRegistration,
    InputAssignment, InputClientRange, OffChainCoordinatorServer, OneOffShutdownConfig,
    OpenExecutionRegistration, DEFAULT_ONE_OFF_SHUTDOWN_GRACE,
};
use stoffel_mpc_coordinator_shared::rpc::RPCServerConnection;
use stoffel_mpc_coordinator_shared::self_signed_certs::{parse_ca_root, CohortTrust};
use stoffel_mpc_coordinator_shared::{CoordinatorError, ExecutionId};
use stoffel_vm_types::compiled_binary::{ClientIoManifest, ClientIoSchema, MpcBackend};
use x509_parser::prelude::*;

#[derive(ValueEnum, Clone, Debug, Default)]
#[clap(rename_all = "lower")]
enum Backend {
    #[default]
    HoneyBadger,
    Avss,
}

/// `--admission`: how the one-off execution's clients are admitted.
#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[clap(rename_all = "kebab-case")]
enum Admission {
    /// Every client is named at startup, with --client-bindings or --output-clients.
    #[default]
    PreRegistered,
    /// Only the program's client slots are fixed at startup; any native mTLS client that is not
    /// an MPC party binds a free slot with `associate_client`. Browser clients cannot join.
    Open,
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Registers exactly one execution, formatted as <hash>,<execution-id>, before listening,
    /// and exits once a party explicitly requests it via the `request_shutdown` RPC method
    /// (stoffel-run's `--one-off` flag does this once it has confirmed the execution reached
    /// ProgramFinished). Omit for a standing coordinator that keeps running and accepts further
    /// registrations.
    #[arg(long, value_parser = parse_one_off)]
    one_off: Option<OneOff>,

    /// Maximum time after a one-off shutdown request to wait for every MPC party to acknowledge
    /// ProgramFinished. The coordinator exits sooner as soon as all parties acknowledge.
    #[arg(long, default_value_t = DEFAULT_ONE_OFF_SHUTDOWN_GRACE.as_secs())]
    one_off_shutdown_grace_secs: u64,

    #[arg(long, required=true, value_delimiter=',', num_args=1..)]
    initial_mpc_nodes: Vec<String>,

    #[arg(long)]
    server_cert: String,

    #[arg(long)]
    server_key: String,

    #[arg(long)]
    n: u64,

    #[arg(long)]
    t: u64,

    #[arg(long)]
    n_inputs: Option<u64>,

    #[arg(long, value_delimiter=',', num_args=0..)]
    output_clients: Vec<String>,

    #[arg(long)]
    program: Option<String>,

    #[arg(long, value_delimiter=',', num_args=0..)]
    client_bindings: Vec<String>,

    /// How the --one-off execution admits clients. `open` requires --one-off and --program, and
    /// takes its client slots from the program's client IO manifest, whose `client_slot`s must
    /// be exactly 0..k; it refuses --client-bindings, --output-clients and --n-inputs, since no
    /// client is named at startup. Use `open` only where reaching the coordinator is already
    /// access-controlled: anyone who completes an mTLS handshake can bind every slot.
    #[arg(long, value_enum, default_value_t = Admission::PreRegistered)]
    admission: Admission,

    #[arg(long, default_value = "127.0.0.1")]
    addr: String,

    #[arg(long, default_value_t = 31415)]
    port: u16,

    #[arg(long, default_value = "honeybadger")]
    backend: Backend,

    /// Bind address for an additional browser-client listener, served over ordinary
    /// server-authenticated TLS instead of the mutual TLS --addr/--port uses (a browser cannot
    /// present a TLS client certificate at all; see stoffel_mpc_coordinator_off_chain::browser_rpc's
    /// module doc). Requires --browser-tls-cert-chain and --browser-tls-key. Not yet supported
    /// together with --one-off.
    #[arg(
        long,
        requires = "browser_tls_cert_chain",
        requires = "browser_tls_key"
    )]
    browser_addr: Option<String>,

    #[arg(long, default_value_t = 31416)]
    browser_port: u16,

    /// PEM certificate chain (leaf first) for the browser listener. Typically CA-issued (e.g.
    /// Let's Encrypt/ACM): browsers reject a self-signed certificate on a raw WebSocket handshake
    /// outright, with no prompt to accept it.
    #[arg(long, requires = "browser_addr")]
    browser_tls_cert_chain: Option<String>,

    #[arg(long, requires = "browser_addr")]
    browser_tls_key: Option<String>,

    /// WebAuthn relying party ID for the browser listener's `browser_bind_webauthn_identity`
    /// RPC - the site's own hostname exactly as it appears in the URL bar for every page that
    /// calls `navigator.credentials.get()`/`create()` (e.g. `vote.example.com`, not an IP or a
    /// bare `--browser-addr` bind address, which is typically not what voters' browsers see).
    #[arg(long, requires = "browser_addr")]
    webauthn_rp_id: Option<String>,

    /// Directory of registered clients' raw public-key files (`{client_name}.crt`) - the same
    /// catalog StoffelVM's standing parties already load. Paired with
    /// --client-credential-id-dir to let the browser listener's `browser_bind_webauthn_identity`
    /// look a WebAuthn credential up directly instead of scanning every roster candidate. Both
    /// flags are optional - omitting either just falls back to the scan for every bind.
    #[arg(long, requires = "browser_addr")]
    client_cert_dir: Option<String>,

    /// Directory of registered clients' WebAuthn credential-ID files (`{client_name}.id`,
    /// raw `credential.rawId` bytes) - see --client-cert-dir.
    #[arg(long, requires = "browser_addr")]
    client_credential_id_dir: Option<String>,

    /// Pinned cohort CA root certificate (PEM or DER). The native mTLS listener then accepts
    /// only client certificates (clients and MPC parties) issued under this root. Required when
    /// --addr is not a loopback address, unless --allow-self-signed-cohort is given.
    #[arg(long, conflicts_with = "allow_self_signed_cohort")]
    cohort_ca_root: Option<String>,

    /// Accept any self-signed client certificate on the native mTLS listener. Verifies nothing
    /// beyond key possession; local development only. Implied when --addr is a loopback address
    /// and --cohort-ca-root is not given.
    #[arg(long)]
    allow_self_signed_cohort: bool,
}

/// Resolves how the native listener authenticates client certificates.
fn client_identity_mode(args: &Args) -> Result<CohortTrust, String> {
    if let Some(path) = &args.cohort_ca_root {
        let bytes = fs::read(path).map_err(|e| format!("read --cohort-ca-root {path}: {e}"))?;
        let root = parse_ca_root(&bytes).map_err(|e| format!("--cohort-ca-root {path}: {e}"))?;
        return Ok(CohortTrust::PinnedRoot(root));
    }
    if args.allow_self_signed_cohort || is_loopback_host(&args.addr) {
        return Ok(CohortTrust::DevSelfSigned);
    }
    Err(format!(
        "listening on non-loopback address '{}' requires --cohort-ca-root <path> to authenticate \
         client certificates (or --allow-self-signed-cohort for local development only)",
        args.addr
    ))
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn parse_nonzero_execution_id(value: &str) -> Result<ExecutionId, String> {
    let execution_id = value
        .parse::<ExecutionId>()
        .map_err(|error| error.to_string())?;
    if execution_id.is_zero() {
        return Err("execution ID must be nonzero".to_string());
    }
    Ok(execution_id)
}

#[derive(Clone, Debug)]
struct OneOff {
    hash: [u8; 32],
    execution_id: ExecutionId,
}

fn parse_one_off(value: &str) -> Result<OneOff, String> {
    let (hash, execution_id) = value
        .split_once(',')
        .ok_or_else(|| "--one-off must be formatted as <hash>,<execution-id>".to_string())?;
    let hash: [u8; 32] = hex::decode(hash)
        .map_err(|error| format!("invalid hash: {error}"))?
        .try_into()
        .map_err(|_| "hash should be 32 bytes".to_string())?;
    let execution_id = parse_nonzero_execution_id(execution_id)?;
    Ok(OneOff { hash, execution_id })
}

/// The client slots of an open execution, from the program's client IO manifest. Slot indices
/// are the manifest's `client_slot`s, so they must be exactly `0..k`.
fn build_open_client_slots(
    manifest: ClientIoManifest,
) -> Result<Vec<ClientSlotSpec>, CoordinatorError> {
    let mut schemas = manifest.clients;
    schemas.sort_by_key(|schema| schema.client_slot);
    for (position, schema) in schemas.iter().enumerate() {
        if schema.client_slot != position as u64 {
            return Err(CoordinatorError::JSONError(format!(
                "open admission needs client_slots 0..{}, but the manifest has slot {} at position {position}",
                schemas.len(),
                schema.client_slot
            )));
        }
    }
    Ok(schemas
        .into_iter()
        .map(|schema| ClientSlotSpec {
            input_count: schema.inputs.len() as u64,
            output_count: schema.outputs.len() as u64,
        })
        .collect())
}

type InputAssignmentBuildResult = (InputAssignment, Vec<ClientIdentity>);

fn build_input_assignment(
    manifest: ClientIoManifest,
    bindings: Vec<(u64, ClientIdentity)>,
) -> Result<InputAssignmentBuildResult, CoordinatorError> {
    let mut by_slot: HashMap<u64, ClientIoSchema> = HashMap::new();
    for schema in manifest.clients {
        let client_slot = schema.client_slot;
        if by_slot.insert(client_slot, schema).is_some() {
            return Err(CoordinatorError::JSONError(format!(
                "Duplicate client_slot {client_slot} in client IO manifest"
            )));
        }
    }

    let mut bound_clients = Vec::new();
    for (client_slot, client) in bindings {
        let schema = by_slot.remove(&client_slot).ok_or_else(|| {
            CoordinatorError::JSONError(format!(
                "No client IO manifest entry for bound client_slot {client_slot}"
            ))
        })?;
        bound_clients.push((
            client,
            client_slot,
            schema.inputs.len() as u64,
            schema.outputs.len() as u64,
        ));
    }

    if !by_slot.is_empty() {
        let mut unbound_slots = by_slot.keys().copied().collect::<Vec<_>>();
        unbound_slots.sort_unstable();
        return Err(CoordinatorError::JSONError(format!(
            "Client IO manifest slots are not bound to off-chain identities: {unbound_slots:?}"
        )));
    }

    let mut seen_clients = std::collections::HashSet::new();
    let mut clients = Vec::new();
    let mut ranges = Vec::new();
    let mut output_clients = Vec::new();
    for (client, _client_slot, input_count, output_count) in bound_clients {
        if !seen_clients.insert(client.clone()) {
            return Err(CoordinatorError::JSONError(
                "Client identity is bound to multiple client IO slots".to_string(),
            ));
        }
        if output_count > 0 {
            output_clients.push(client.clone());
        }
        if input_count == 0 {
            continue;
        }
        let client_index = u32::try_from(clients.len()).map_err(|_| {
            CoordinatorError::JSONError("too many distinct input clients".to_string())
        })?;
        clients.push(client);
        ranges.push(InputClientRange {
            client_index,
            count: input_count,
        });
    }

    Ok((InputAssignment { clients, ranges }, output_clients))
}

/// A browser-client listener's bind address and PEM certificate chain/key, distinct from the
/// native mTLS listener's self-signed DER cert/key: browsers need a real, CA-trusted chain since
/// there is no prompt to accept a self-signed one on a raw WebSocket handshake.
struct BrowserTls {
    addr: String,
    port: u16,
    cert_chain_pem: Vec<u8>,
    key_pem: Vec<u8>,
    webauthn_rp_id: String,
    /// (client_cert_dir, client_credential_id_dir) - see
    /// stoffel_mpc_coordinator_off_chain::browser_rpc::coordinator_browser_methods's doc.
    /// `None` unless both --client-cert-dir and --client-credential-id-dir were given.
    client_credential_id_dirs: Option<(String, String)>,
}

#[allow(clippy::too_many_arguments)]
async fn run_coord<C>(
    server_state: CoordinatorRPCServerSharedBase,
    addr: &str,
    port: u16,
    t: u64,
    server_cert_der: Vec<u8>,
    server_key_der: Vec<u8>,
    browser_tls: Option<BrowserTls>,
    client_identity: CohortTrust,
) where
    C: RPCServerConnection<Internal = CoordinatorRPCServerSharedBase>,
{
    let _coord = match browser_tls {
        Some(browser_tls) => {
            let client_credential_id_dirs = browser_tls.client_credential_id_dirs.as_ref().map(
                |(cert_dir, credential_id_dir)| {
                    (
                        std::path::Path::new(cert_dir.as_str()),
                        std::path::Path::new(credential_id_dir.as_str()),
                    )
                },
            );
            OffChainCoordinatorServer::<C>::start_coord_with_browser_tls_and_client_identity(
                server_state,
                addr,
                port,
                server_cert_der,
                server_key_der,
                &browser_tls.addr,
                browser_tls.port,
                browser_tls.cert_chain_pem,
                browser_tls.key_pem,
                &browser_tls.webauthn_rp_id,
                client_credential_id_dirs,
                client_identity,
            )
            .await
            .expect("failed to start coordinator")
        }
        None => OffChainCoordinatorServer::<C>::start_coord_with_client_identity(
            server_state,
            addr,
            port,
            t,
            server_cert_der,
            server_key_der,
            client_identity,
        )
        .await
        .expect("failed to start coordinator"),
    };
    println!("Listening on {}:{}", addr, port);

    tokio::time::sleep(tokio::time::Duration::MAX).await;
}

/// Runs the coordinator for exactly `execution_id`, exiting once a party explicitly requests it
/// via the `request_shutdown` RPC method (stoffel-run's `--one-off` bootnode does this after it
/// has itself confirmed the execution reached ProgramFinished).
#[allow(clippy::too_many_arguments)]
async fn run_coord_one_off<C>(
    mut server_state: CoordinatorRPCServerSharedBase,
    addr: &str,
    port: u16,
    server_cert_der: Vec<u8>,
    server_key_der: Vec<u8>,
    execution_id: ExecutionId,
    shutdown_grace: std::time::Duration,
    client_identity: CohortTrust,
) where
    C: RPCServerConnection<Internal = CoordinatorRPCServerSharedBase>,
{
    // Registered before the listener starts, so no client can call request_shutdown before
    // the coordinator is watching for it.
    let shutdown_requested = server_state.watch_for_shutdown_request(execution_id);

    println!(
        "Listening on {}:{} (one-off execution {})",
        addr, port, execution_id
    );
    OffChainCoordinatorServer::<C>::start_coord_one_off_with_client_identity(
        server_state,
        addr,
        port,
        server_cert_der,
        server_key_der,
        shutdown_requested,
        OneOffShutdownConfig {
            execution_id,
            grace: shutdown_grace,
        },
        client_identity,
    )
    .await
    .expect("failed to run coordinator");
    println!("Shutdown requested, exiting");
}

#[tokio::main]
async fn main() {
    println!(
        "Executing: {}",
        std::env::args().collect::<Vec<_>>().join(" ")
    );

    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install default crypto provider");

    let args = Args::parse();
    let client_identity = client_identity_mode(&args).unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        std::process::exit(2);
    });

    let n = args.n;
    let t = args.t;
    let parse_public_keys = |cert_files: &[String]| -> Vec<Vec<u8>> {
        cert_files
            .iter()
            .map(|cert_file| {
                let cert_der = fs::read(cert_file)
                    .unwrap_or_else(|_| panic!("could not read certificate file {cert_file}"));
                let (_remainder, parsed_cert) = X509Certificate::from_der(&cert_der)
                    .unwrap_or_else(|_| {
                        panic!("Failed to parse X.509 certificate DER {cert_file}")
                    });
                parsed_cert
                    .public_key()
                    .subject_public_key
                    .data
                    .as_ref()
                    .to_vec()
            })
            .collect()
    };

    let public_keys = parse_public_keys(&args.initial_mpc_nodes);
    assert!(n > 0, "--n must be greater than zero");
    assert_eq!(
        public_keys.len(),
        usize::try_from(n).expect("--n does not fit in usize"),
        "--n must match the number of --initial-mpc-nodes"
    );
    assert!(t < n, "--t must be less than --n");
    let unique_public_keys = public_keys.iter().collect::<std::collections::HashSet<_>>();
    assert_eq!(
        unique_public_keys.len(),
        public_keys.len(),
        "--initial-mpc-nodes must contain unique identities"
    );
    let output_client_keys = parse_public_keys(&args.output_clients);
    let binding_keys = |bindings: &[String]| -> Vec<(u64, Vec<u8>)> {
        bindings
            .iter()
            .map(|binding| {
                let (slot, cert_file) = binding
                    .split_once('=')
                    .expect("client binding must be formatted as <client_slot>=<cert>");
                let slot = slot.parse::<u64>().expect("invalid client slot");
                let key = parse_public_keys(&[cert_file.to_string()])
                    .into_iter()
                    .next()
                    .expect("binding key");
                (slot, key)
            })
            .collect()
    };

    let server_cert_der = fs::read(&args.server_cert)
        .unwrap_or_else(|_| panic!("could not read certificate file {}", args.server_cert));
    let server_key_der = fs::read(args.server_key).unwrap();

    assert!(
        args.browser_addr.is_none() || args.one_off.is_none(),
        "--browser-addr is not yet supported together with --one-off"
    );
    let browser_tls = args.browser_addr.map(|browser_addr| {
        let cert_chain_pem = fs::read(
            args.browser_tls_cert_chain
                .as_deref()
                .expect("--browser-tls-cert-chain (clap requires it with --browser-addr)"),
        )
        .expect("could not read --browser-tls-cert-chain");
        let key_pem = fs::read(
            args.browser_tls_key
                .as_deref()
                .expect("--browser-tls-key (clap requires it with --browser-addr)"),
        )
        .expect("could not read --browser-tls-key");
        let webauthn_rp_id = args
            .webauthn_rp_id
            .expect("--webauthn-rp-id (clap requires it with --browser-addr)");
        // Both flags are required together (see load_credential_id_index) - if only one was
        // given, the other is silently treated as absent too rather than erroring, matching
        // that function's own "missing just falls back to the scan" tolerance.
        let client_credential_id_dirs = match (args.client_cert_dir, args.client_credential_id_dir)
        {
            (Some(cert_dir), Some(credential_id_dir)) => Some((cert_dir, credential_id_dir)),
            _ => None,
        };
        BrowserTls {
            addr: browser_addr,
            port: args.browser_port,
            cert_chain_pem,
            key_pem,
            webauthn_rp_id,
            client_credential_id_dirs,
        }
    });

    let addr = args.addr.as_str();
    let port = args.port;
    let mut server_state =
        CoordinatorRPCServerSharedBase::new(n, t, public_keys).expect("invalid coordinator roster");
    let one_off_execution_id = if args.admission == Admission::Open {
        let OneOff { hash, execution_id } = args
            .one_off
            .expect("--admission open requires --one-off: standing coordinators register executions over RPC, which admits pre-registered clients only");
        assert!(
            args.client_bindings.is_empty()
                && args.output_clients.is_empty()
                && args.n_inputs.is_none(),
            "--admission open names no client at startup: drop --client-bindings, --output-clients and --n-inputs"
        );
        let program_path = args
            .program
            .expect("--admission open requires --program, whose manifest fixes the client slots");
        let binary = stoffel_vm_types::compiled_binary::utils::load_from_file(program_path)
            .expect("failed to load Stoffel bytecode");
        let min_output_shares = match binary.client_io_manifest.mpc_backend {
            MpcBackend::HoneyBadger => 2 * t + 1,
            MpcBackend::Avss => t + 1,
        };
        let client_slots = build_open_client_slots(binary.client_io_manifest)
            .expect("failed to read client slots from the client IO manifest");
        server_state
            .register_open_execution(OpenExecutionRegistration {
                execution_id,
                program_hash: hash,
                client_slots,
                min_output_shares,
            })
            .expect("failed to configure initial execution");
        Some(execution_id)
    } else if let Some(OneOff { hash, execution_id }) = args.one_off {
        let (mpc_backend, input_assignment, output_clients, n_inputs) =
            if let Some(program_path) = args.program {
                let binary = stoffel_vm_types::compiled_binary::utils::load_from_file(program_path)
                    .expect("failed to load Stoffel bytecode");
                let mpc_backend = binary.client_io_manifest.mpc_backend;
                let client_bindings = if args.client_bindings.is_empty() {
                    let mut schemas = binary.client_io_manifest.clients.clone();
                    schemas.sort_by_key(|schema| schema.client_slot);
                    assert_eq!(
                schemas.len(),
                output_client_keys.len(),
                "without --client-bindings, --output-clients must match manifest client count"
            );
                    schemas
                        .into_iter()
                        .zip(output_client_keys)
                        .map(|(schema, key)| (schema.client_slot, key))
                        .collect()
                } else {
                    binding_keys(&args.client_bindings)
                };
                let (input_assignment, output_clients) =
                    build_input_assignment(binary.client_io_manifest, client_bindings)
                        .expect("failed to bind client IO manifest");
                let n_inputs = input_assignment
                    .ranges
                    .iter()
                    .map(|range| range.count)
                    .sum::<u64>();
                (mpc_backend, input_assignment, output_clients, n_inputs)
            } else {
                let n_inputs = args
                    .n_inputs
                    .expect("--n-inputs is required when --program is not provided");
                let mpc_backend = match args.backend {
                    Backend::HoneyBadger => MpcBackend::HoneyBadger,
                    Backend::Avss => MpcBackend::Avss,
                };
                (
                    mpc_backend,
                    InputAssignment::default(),
                    output_client_keys,
                    n_inputs,
                )
            };
        let min_output_shares = match mpc_backend {
            MpcBackend::HoneyBadger => 2 * t + 1,
            MpcBackend::Avss => t + 1,
        };
        server_state
            .register_execution(ExecutionRegistration {
                execution_id,
                program_hash: hash,
                n_inputs,
                output_clients,
                input_assignment,
                min_output_shares,
            })
            .expect("failed to configure initial execution");
        Some(execution_id)
    } else {
        None
    };

    match one_off_execution_id {
        Some(execution_id) => {
            run_coord_one_off::<HoneyBadgerCoordinatorConnection>(
                server_state,
                addr,
                port,
                server_cert_der,
                server_key_der,
                execution_id,
                std::time::Duration::from_secs(args.one_off_shutdown_grace_secs),
                client_identity,
            )
            .await;
        }
        None => {
            run_coord::<HoneyBadgerCoordinatorConnection>(
                server_state,
                addr,
                port,
                t,
                server_cert_der,
                server_key_der,
                browser_tls,
                client_identity,
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stoffel_vm_types::{
        compiled_binary::{MpcBackend, MpcCurve},
        core_types::ShareType,
    };

    #[test]
    fn input_assignment_ignores_scalar_share_types() {
        let int_manifest = ClientIoManifest {
            mpc_backend: MpcBackend::HoneyBadger,
            mpc_curve: MpcCurve::Bls12_381,
            clients: vec![ClientIoSchema {
                client_slot: 0,
                inputs: vec![ShareType::default_secret_int()],
                outputs: vec![ShareType::default_secret_int()],
            }],
            ..Default::default()
        };
        let bool_manifest = ClientIoManifest {
            mpc_backend: MpcBackend::Avss,
            mpc_curve: MpcCurve::Ed25519,
            clients: vec![ClientIoSchema {
                client_slot: 0,
                inputs: vec![ShareType::try_secret_int(1).expect("valid bool share type")],
                outputs: vec![ShareType::try_secret_int(1).expect("valid bool share type")],
            }],
            ..Default::default()
        };

        let client = vec![7, 8, 9];
        let (int_layout, int_outputs) =
            build_input_assignment(int_manifest, vec![(0, client.clone())]).unwrap();
        let (bool_layout, bool_outputs) =
            build_input_assignment(bool_manifest, vec![(0, client.clone())]).unwrap();

        assert_eq!(
            int_layout.clients[int_layout.ranges[0].client_index as usize],
            client
        );
        assert_eq!(int_layout.ranges[0].count, 1);
        assert_eq!(int_layout.ranges.len(), bool_layout.ranges.len());
        assert_eq!(int_outputs, bool_outputs);
    }

    #[test]
    fn open_client_slots_follow_the_manifest_slots() {
        let schema = |client_slot, inputs, outputs| ClientIoSchema {
            client_slot,
            inputs: vec![ShareType::default_secret_int(); inputs],
            outputs: vec![ShareType::default_secret_int(); outputs],
        };
        let manifest = |clients| ClientIoManifest {
            mpc_backend: MpcBackend::HoneyBadger,
            mpc_curve: MpcCurve::Bls12_381,
            clients,
            ..Default::default()
        };

        let slots =
            build_open_client_slots(manifest(vec![schema(1, 0, 1), schema(0, 2, 0)])).unwrap();
        assert_eq!(
            slots,
            vec![
                ClientSlotSpec {
                    input_count: 2,
                    output_count: 0
                },
                ClientSlotSpec {
                    input_count: 0,
                    output_count: 1
                },
            ]
        );
        assert!(build_open_client_slots(manifest(vec![schema(0, 1, 0), schema(2, 1, 0)])).is_err());
        assert!(build_open_client_slots(manifest(vec![schema(0, 1, 0), schema(0, 1, 0)])).is_err());
    }

    #[test]
    fn admission_flag_defaults_to_pre_registered() {
        let base = [
            "run-coord",
            "--initial-mpc-nodes",
            "n.der",
            "--server-cert",
            "c",
            "--server-key",
            "k",
            "--n",
            "1",
            "--t",
            "0",
        ];
        let args = Args::try_parse_from(base).unwrap();
        assert_eq!(args.admission, Admission::PreRegistered);
        let args = Args::try_parse_from(base.into_iter().chain(["--admission", "open"])).unwrap();
        assert_eq!(args.admission, Admission::Open);
        assert!(Args::try_parse_from(base.into_iter().chain(["--admission", "invite"])).is_err());
    }

    #[test]
    fn cohort_trust_flags_require_a_choice_off_loopback() {
        let base = [
            "run-coord",
            "--initial-mpc-nodes",
            "n.der",
            "--server-cert",
            "c",
            "--server-key",
            "k",
            "--n",
            "1",
            "--t",
            "0",
        ];
        let parse = |extra: &[&str]| {
            Args::try_parse_from(base.iter().chain(extra.iter()).copied()).unwrap()
        };

        // Loopback (the default --addr) implies DevSelfSigned.
        assert!(matches!(
            client_identity_mode(&parse(&[])),
            Ok(CohortTrust::DevSelfSigned)
        ));
        // A non-loopback bind must choose explicitly.
        let error = client_identity_mode(&parse(&["--addr", "0.0.0.0"])).unwrap_err();
        assert!(error.contains("--cohort-ca-root"), "{error}");
        assert!(matches!(
            client_identity_mode(&parse(&["--addr", "0.0.0.0", "--allow-self-signed-cohort"])),
            Ok(CohortTrust::DevSelfSigned)
        ));

        let root =
            std::env::temp_dir().join(format!("run-coord-cohort-root-{}.der", std::process::id()));
        std::fs::write(&root, [0x30, 0x00]).unwrap();
        let root = root.to_str().unwrap();
        assert!(matches!(
            client_identity_mode(&parse(&["--addr", "0.0.0.0", "--cohort-ca-root", root])),
            Ok(CohortTrust::PinnedRoot(_))
        ));
        let error = client_identity_mode(&parse(&["--cohort-ca-root", "/nonexistent/root.pem"]))
            .unwrap_err();
        assert!(error.contains("/nonexistent/root.pem"), "{error}");

        // The two flags are mutually exclusive.
        assert!(Args::try_parse_from(base.iter().copied().chain([
            "--cohort-ca-root",
            root,
            "--allow-self-signed-cohort",
        ]))
        .is_err());
    }

    #[test]
    fn execution_id_validation_rejects_zero() {
        assert!(parse_nonzero_execution_id(&"00".repeat(32)).is_err());
        let execution_id = ExecutionId::from_bytes([7; 32]);
        assert_eq!(
            parse_nonzero_execution_id(&execution_id.to_string()).unwrap(),
            execution_id,
        );
    }
}
