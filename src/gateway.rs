#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use defguard_wireguard_rs::{WireguardInterfaceApi, net::IpAddrMask};
use tokio::{
    sync::{broadcast, mpsc, oneshot, watch},
    task::JoinSet,
    time::interval,
};
use tonic::Status;
use tracing::instrument;

#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
use crate::enterprise::firewall::ConnectionMonitor;
use crate::{
    config::Config,
    enterprise::firewall::{
        FirewallConfig, FirewallError, FirewallRule, SnatBinding,
        api::{FirewallApi, FirewallManagementApi},
        monitor::{Aggregator, ConnectionEvent},
    },
    error::GatewayError,
    gateway_server::GatewayServer,
    peer::{PeerError, accept_peers, validate_peer},
    proto::{
        common::LogEntry,
        enterprise::monitor::ConnectionEvents,
        gateway::{Configuration, CoreRequest, Peer, Update, UpdateType, core_request, update},
    },
    setup::run_setup,
};

fn cleanup_on_quit(config: &Config, gateway: &Arc<Mutex<Gateway>>) {
    if config.clean_on_quit {
        gateway.lock().unwrap().purge();
    }
}

/// Runs initial setup and keeps the gRPC server available until shutdown.
pub async fn run_gateway_loop(
    config: Config,
    gateway: Arc<Mutex<Gateway>>,
    logs_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<LogEntry>>>,
    tls_config: Option<TlsConfig>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tls_config = if let Some(tls_config) = tls_config {
        log::info!(
            "Using existing gRPC TLS certificates from {}",
            config.cert_dir.display()
        );
        tls_config
    } else {
        log::info!(
            "gRPC TLS certificates not found in {}. They will be generated during setup.",
            config.cert_dir.display()
        );
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                cleanup_on_quit(&config, &gateway);
                return;
            }
            result = run_setup(&config, Arc::clone(&logs_rx)) => match result {
                Ok(tls_config) => tls_config,
                Err(err) => {
                    error!("Failed to run setup: {err}");
                    return;
                }
            }
        }
    };

    loop {
        let (reset_tx, mut reset_rx) = oneshot::channel();
        let mut gateway_server =
            GatewayServer::new(Arc::clone(&gateway), config.cert_dir.clone(), reset_tx);
        gateway_server.set_tls_config(tls_config.clone());
        let mut server_tasks = JoinSet::new();
        server_tasks.spawn(gateway_server.start(config.clone()));

        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                server_tasks.abort_all();
                while server_tasks.join_next().await.is_some() {}
                cleanup_on_quit(&config, &gateway);
                return;
            }
            // The purge RPC requested setup mode.
            reset = &mut reset_rx => {
                if reset.is_err() {
                    match server_tasks.join_next().await {
                        Some(Ok(Ok(()))) | None => (),
                        Some(Ok(Err(err))) => {
                            error!("gRPC server task failed: {err}");
                            return;
                        }
                        Some(Err(err)) => {
                            error!("gRPC server task failed: {err}");
                            return;
                        }
                    }
                    break;
                }

                server_tasks.abort_all();
                while server_tasks.join_next().await.is_some() {}

                log::info!("Restarting setup server after purge request");
                tls_config = tokio::select! {
                    biased;
                    _ = shutdown.changed() => {
                        cleanup_on_quit(&config, &gateway);
                        return;
                    }
                    result = run_setup(&config, Arc::clone(&logs_rx)) => match result {
                        Ok(tls_config) => tls_config,
                        Err(err) => {
                            error!("Failed to run setup {err}");
                            return;
                        }
                    }
                };
            }
            result = server_tasks.join_next() => {
                match result {
                    Some(Ok(Ok(()))) | None => (),
                    Some(Ok(Err(err))) => {
                        error!("gRPC server task failed: {err}");
                        return;
                    }
                    Some(Err(err)) => {
                        error!("gRPC server task failed: {err}");
                        return;
                    }
                }
                break;
            }
        }
    }
}

// Helper struct which stores just the interface config without peers.
#[derive(Clone, PartialEq)]
struct InterfaceConfiguration {
    name: String,
    private_key: String,
    addresses: Vec<IpAddrMask>,
    port: u16,
    mtu: u32,
    fwmark: u32,
}

impl From<&Configuration> for InterfaceConfiguration {
    fn from(config: &Configuration) -> Self {
        // Try to convert an array of `String`s to `IpAddrMask`, leaving out the failed ones.
        let addresses = config
            .addresses
            .iter()
            .filter_map(|s| IpAddrMask::from_str(s).ok())
            .collect();
        Self {
            name: config.name.clone(),
            private_key: config.private_key.clone(),
            addresses,
            port: config.port as u16,
            mtu: config.mtu,
            fwmark: config.fwmark,
        }
    }
}

impl InterfaceConfiguration {
    fn with_peers(
        &self,
        peers: Vec<defguard_wireguard_rs::peer::Peer>,
    ) -> defguard_wireguard_rs::InterfaceConfiguration {
        defguard_wireguard_rs::InterfaceConfiguration {
            name: self.name.clone(),
            prvkey: self.private_key.clone(),
            addresses: self.addresses.clone(),
            port: self.port,
            peers,
            mtu: Some(self.mtu),
            fwmark: Some(self.fwmark),
        }
    }
}

type PubKey = String;

/// Number of connection events buffered for each subscriber.
const CONNECTION_EVENTS_CAPACITY: usize = 1024;
/// Maximum number of connection events sent to Core in a single message. A single encoded event
/// takes at most ~100 bytes, so this keeps messages well under the default 4 MB gRPC limit.
const CONNECTION_EVENTS_PER_MESSAGE: usize = 10_000;

#[derive(Clone, Debug)]
pub struct TlsConfig {
    pub grpc_cert_pem: String,
    pub grpc_key_pem: String,
    /// PEM-encoded CA certificate used to verify Core's mTLS client certificate chain.
    pub grpc_ca_cert_pem: String,
    /// DER-encoded Core client certificate; used to extract and pin the expected serial.
    pub core_client_cert_der: Vec<u8>,
}

pub struct Gateway {
    config: Config,
    interface_configuration: Option<InterfaceConfiguration>,
    peers: HashMap<PubKey, Peer>,
    pub(crate) wgapi: Arc<Mutex<dyn WireguardInterfaceApi + Send + Sync + 'static>>,
    firewall_config: Option<FirewallConfig>,
    pub connected: Arc<AtomicBool>,
    // Transmission channel. Important: allows only one connected client.
    pub(crate) client_tx: Option<mpsc::UnboundedSender<Result<CoreRequest, Status>>>,
    pub(crate) tls_config: Option<TlsConfig>,
    /// Connection monitoring events.
    connection_events: broadcast::Sender<ConnectionEvent>,
    /// Core asks this Gateway to collect connection events.
    connection_monitoring: bool,
    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
    connection_monitor: Option<ConnectionMonitor>,
}

impl Gateway {
    pub fn new(
        config: Config,
        wgapi: impl WireguardInterfaceApi + Send + Sync + 'static,
    ) -> Result<Self, GatewayError> {
        Ok(Self {
            config,
            interface_configuration: None,
            peers: HashMap::new(),
            wgapi: Arc::new(Mutex::new(wgapi)),
            firewall_config: None,
            connected: Arc::new(AtomicBool::new(false)),
            client_tx: None,
            tls_config: None,
            connection_events: broadcast::channel(CONNECTION_EVENTS_CAPACITY).0,
            connection_monitoring: false,
            #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
            connection_monitor: None,
        })
    }

    /// Sender of connection monitoring events; call `subscribe()` on it to listen to them.
    ///
    /// Events are only published while [`Self::connection_monitor_enabled`] holds.
    #[must_use]
    pub fn connection_events(&self) -> broadcast::Sender<ConnectionEvent> {
        self.connection_events.clone()
    }

    /// Whether this Gateway collects connection events: Core asks for it, the platform supports
    /// it, and neither connection monitoring nor firewall management is disabled locally.
    const fn connection_monitor_enabled(&self) -> bool {
        cfg!(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "macos"
        )) && self.connection_monitoring
            && !self.config.disable_connection_monitor
            && !self.config.disable_firewall_management
    }

    /// Whether the connection monitor must start or stop to match
    /// [`Self::connection_monitor_enabled`].
    fn connection_monitor_changed(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
        let running = self.connection_monitor.is_some();
        #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
        let running = false;
        running != self.connection_monitor_enabled()
    }

    /// Log why this Gateway will not collect the connection events Core asks for.
    fn warn_if_connection_monitoring_refused(&self) {
        if !self.connection_monitoring {
            return;
        }
        if !cfg!(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "macos"
        )) {
            warn!("Core requested connection monitoring, but this platform does not support it");
        } else if self.config.disable_connection_monitor {
            warn!("Core requested connection monitoring, but it is disabled on this Gateway");
        } else if self.config.disable_firewall_management {
            warn!(
                "Core requested connection monitoring, but it needs firewall management, which is \
                disabled on this Gateway"
            );
        }
    }

    /// Start or stop monitoring connections on the VPN interface to match
    /// [`Self::connection_monitor_enabled`].
    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
    fn sync_connection_monitor(&mut self) {
        if !self.connection_monitor_enabled() {
            // Dropping the monitor unregisters it.
            self.connection_monitor = None;
            return;
        }
        if self.connection_monitor.is_some() {
            return;
        }
        match ConnectionMonitor::register(
            &self.config.ifname,
            self.config.pflog_ifname,
            self.connection_events.clone(),
        ) {
            Ok(monitor) => self.connection_monitor = Some(monitor),
            Err(err) => error!("Failed to start connection monitoring: {err}"),
        }
    }

    /// Purge the `Gateway` and prepare to enter setup mode.
    pub(crate) fn purge(&mut self) {
        // Drop the interface.
        if let Err(err) = self
            .wgapi
            .lock()
            .expect("Failed to lock Gateway::wgapi")
            .remove_interface()
        {
            error!("Gateway purge failed to drop the interface: {err}");
        }
        // Cleanup the firewall.
        if let Err(err) = self.cleanup_firewall() {
            error!("Gateway purge failed to cleanup firewall rules: {err}");
        }
        // Reset connection state.
        self.interface_configuration = None;
        self.peers.clear();
        self.client_tx = None;
        self.connected.store(false, Ordering::Relaxed);
    }

    /// Grace period to wait after a Core disconnect before purging the interface.
    /// Zero means purge immediately (no grace).
    pub(crate) fn disconnect_grace_period(&self) -> Duration {
        Duration::from_secs(self.config.core_disconnect_grace_period)
    }

    // Replace current peer map with a new list of peers.
    fn replace_peers(&mut self, new_peers: Vec<Peer>) {
        debug!("Replacing stored peers with {} new peers", new_peers.len());
        let peers = new_peers
            .into_iter()
            .map(|peer| (peer.pubkey.clone(), peer))
            .collect();
        self.peers = peers;
    }

    // Check if new received configuration is different than current one.
    fn is_interface_config_changed(
        &self,
        new_interface_configuration: &InterfaceConfiguration,
        new_peers: &[Peer],
    ) -> bool {
        if let Some(current_configuration) = &self.interface_configuration {
            return current_configuration != new_interface_configuration
                || self.is_peer_list_changed(new_peers);
        }
        true
    }

    // Check if new peers are the same as the stored ones.
    fn is_peer_list_changed(&self, new_peers: &[Peer]) -> bool {
        // check if number of peers is different
        if self.peers.len() != new_peers.len() {
            return true;
        }

        // check if all pubkeys are the same
        if !new_peers
            .iter()
            .map(|peer| &peer.pubkey)
            .all(|k| self.peers.contains_key(k))
        {
            return true;
        }

        // Check if all IP addresses are the same.
        !new_peers.iter().all(|peer| {
            self.peers
                .get(&peer.pubkey)
                .is_some_and(|p| peer.allowed_ips == p.allowed_ips)
        })
    }

    /// Checks whether the firewall config have changed.
    fn has_firewall_config_changed(&self, new_fw_config: &FirewallConfig) -> bool {
        if let Some(current_config) = &self.firewall_config {
            return current_config.default_policy != new_fw_config.default_policy
                || self.have_firewall_rules_changed(&new_fw_config.rules)
                || self.have_snat_bindings_changed(&new_fw_config.snat_bindings);
        }

        true
    }

    /// Checks whether the firewall rules have changed.
    fn have_firewall_rules_changed(&self, new_rules: &[FirewallRule]) -> bool {
        debug!("Checking if Defguard ACL rules have changed");
        if let Some(current_config) = &self.firewall_config {
            let current_rules = &current_config.rules;
            if current_rules.len() != new_rules.len() {
                debug!("Number of Defguard ACL rules is different, so the rules have changed");
                return true;
            }

            for rule in new_rules {
                if !current_rules.contains(rule) {
                    debug!("Found a new Defguard ACL rule: {rule:?}. Rules have changed.");
                    return true;
                }
            }

            for rule in current_rules {
                if !new_rules.contains(rule) {
                    debug!("Found a removed Defguard ACL rule: {rule:?}. Rules have changed.");
                    return true;
                }
            }

            debug!(
                "Defguard ACL rules are the same. Rules have not changed. My rules: \
                {current_rules:?}, new rules: {new_rules:?}"
            );
            false
        } else {
            debug!(
                "There are new Defguard ACL rules in the new configuration, but we don't have \
                any in the current one. Rules have changed."
            );
            true
        }
    }

    /// Checks whether SNAT bindings have changed.
    fn have_snat_bindings_changed(&self, new_bindings: &[SnatBinding]) -> bool {
        debug!("Checking if SNAT bindings have changed");
        if let Some(current_config) = &self.firewall_config {
            let current_bindings = &current_config.snat_bindings;
            if current_bindings.len() != new_bindings.len() {
                debug!("Number of SNAT bindings is different, so the bindings have changed");
                return true;
            }

            for binding in new_bindings {
                if !current_bindings.contains(binding) {
                    debug!("Found a new SNAT binding: {binding:?}. Bindings have changed.");
                    return true;
                }
            }

            for binding in current_bindings {
                if !new_bindings.contains(binding) {
                    debug!("Found a removed SNAT binding: {binding:?}. Bindings have changed.");
                    return true;
                }
            }

            debug!(
                "SNAT bindings are the same. Bindings have not changed. My bindings: \
                {current_bindings:?}, new bindings: {new_bindings:?}"
            );
            false
        } else {
            debug!(
                "There are new SNAT bindings in the new configuration, but we don't have any in \
                the current one. Bindings have changed."
            );
            true
        }
    }

    /// Process and apply firewall configuration changes.
    /// - If the main config changed (default policy), reconfigure the whole firewall.
    /// - If only the rules changed, apply the new rules. Currently also reconfigures the whole
    ///   firewall but that should be temporary.
    /// - If there is no configuration, but connection monitoring is enabled, allow all traffic.
    fn process_firewall_changes(
        &mut self,
        fw_config: Option<&FirewallConfig>,
    ) -> Result<(), GatewayError> {
        match fw_config {
            Some(fw_config) => {
                debug!("Received firewall configuration: {fw_config:?}");
                self.apply_firewall_config(fw_config)?;
            }
            None if self.connection_monitor_enabled() => {
                debug!("No firewall configuration, setting up firewall for connection monitoring");
                self.apply_firewall_config(&FirewallConfig::allow_all())?;
            }
            None => {
                debug!("Received firewall configuration is empty, cleaning up firewall rules");
                self.cleanup_firewall()?;
                debug!("Cleaned up firewall rules");
            }
        }

        Ok(())
    }

    /// Apply `fw_config`, unless it's already applied.
    fn apply_firewall_config(&mut self, fw_config: &FirewallConfig) -> Result<(), GatewayError> {
        // FreeBSD and macOS rules log to the monitor's pflog interface, so a monitor change
        // re-applies the rules.
        if !self.has_firewall_config_changed(fw_config) && !self.connection_monitor_changed() {
            debug!(
                "Received firewall configuration is the same as current one. Skipping \
                reconfiguration."
            );
            return Ok(());
        }
        debug!(
            "Received firewall configuration is different than current one. Reconfiguring \
            firewall..."
        );
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
        self.sync_connection_monitor();
        let mut firewall_api = FirewallApi::new(&self.config.ifname)?;
        // Log only while the monitor (which owns the pflog interface) is running.
        #[cfg(any(target_os = "freebsd", target_os = "macos"))]
        {
            firewall_api.log_interface = self
                .connection_monitor
                .as_ref()
                .map(ConnectionMonitor::pflog_unit);
        }
        firewall_api.setup(fw_config.default_policy, self.config.fw_priority)?;
        firewall_api.setup_nat(self.config.masquerade, &fw_config.snat_bindings)?;
        firewall_api.add_rules(&fw_config.rules)?;
        self.firewall_config = Some(fw_config.clone());
        info!("Reconfigured firewall with new configuration");
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
        if let Some(monitor) = &self.connection_monitor {
            monitor.update_rules(fw_config);
        }

        Ok(())
    }

    fn cleanup_firewall(&mut self) -> Result<(), FirewallError> {
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
        {
            // Dropping the monitor unregisters it.
            self.connection_monitor = None;
        }
        let mut firewall_api = FirewallApi::new(&self.config.ifname)?;
        firewall_api.cleanup()?;
        firewall_api.setup_nat(self.config.masquerade, &[])?;
        self.firewall_config = None;

        Ok(())
    }

    /// Performs complete interface reconfiguration based on `configuration` object.
    /// Called when gateway (re)connects to gRPC endpoint and retrieves complete
    /// network and peers data.
    pub(crate) fn configure(
        &mut self,
        new_configuration: Configuration,
    ) -> Result<(), GatewayError> {
        debug!(
            "Received configuration, reconfiguring WireGuard interface {} (addresses: {:?})",
            new_configuration.name, new_configuration.addresses
        );

        trace!("Received configuration: {new_configuration:?}");

        // configure() is the sole owner of interface existence; recreate it if
        // it was removed (e.g. by purge during a disconnect).
        {
            let mut wgapi = self.wgapi.lock().expect("Failed to lock Gateway::wgapi");
            if wgapi.read_interface_data().is_err() {
                info!(
                    "WireGuard interface {} is not present, creating it",
                    new_configuration.name
                );
                wgapi.create_interface()?;
            }
        }

        let new_interface_configuration = InterfaceConfiguration::from(&new_configuration);
        let accepted = accept_peers(new_configuration.peers);

        if self.is_interface_config_changed(&new_interface_configuration, &accepted.proto) {
            debug!(
                "Received configuration is different than the current one. Reconfiguring interface."
            );
            let config = new_interface_configuration.with_peers(accepted.wireguard);

            self.wgapi.lock().unwrap().configure_interface(&config)?;
            info!(
                "Reconfigured WireGuard interface {} (addresses: {:?})",
                new_configuration.name, new_configuration.addresses
            );
            debug!(
                "Reconfigured WireGuard interface with {} peers",
                accepted.proto.len()
            );
            // store new configuration and peers
            self.interface_configuration = Some(new_interface_configuration);
            self.replace_peers(accepted.proto);
        } else {
            debug!(
                "Received configuration is identical to the current one. Skipping interface \
                reconfiguration."
            );
        }

        if self.connection_monitoring != new_configuration.connection_monitoring {
            self.connection_monitoring = new_configuration.connection_monitoring;
            self.warn_if_connection_monitoring_refused();
        }

        // Process received firewall configuration, unless firewall management is disabled.
        if self.config.disable_firewall_management {
            debug!("Firewall management is disabled. Skipping updating firewall configuration");
        } else {
            let new_firewall_configuration =
                if let Some(firewall_config) = new_configuration.firewall_config {
                    Some(FirewallConfig::from_proto(firewall_config)?)
                } else {
                    None
                };

            self.process_firewall_changes(new_firewall_configuration.as_ref())?;
        }

        Ok(())
    }

    /// Send message to the connected client.
    fn send_to_client(&self, message: &CoreRequest) {
        if let Some(tx) = &self.client_tx
            && tx.send(Ok(message.clone())).is_err()
        {
            warn!("Failed to send message to Core.");
        }
    }

    #[instrument(skip_all)]
    pub(crate) fn handle_updates(&mut self, update: Update) {
        debug!("Received update: {update:?}");
        match update.update {
            Some(update::Update::Network(configuration)) => {
                if let Err(err) = self.configure(configuration) {
                    error!("Failed to update network configuration: {err}");
                }
            }
            Some(update::Update::Peer(peer_config)) => {
                debug!("Applying peer configuration: {peer_config:?}");
                if UpdateType::try_from(update.update_type) == Ok(UpdateType::Delete) {
                    debug!("Deleting peer {peer_config:?}");
                    self.peers.remove(&peer_config.pubkey);
                    match peer_config.pubkey.as_str().try_into() {
                        Ok(key) => {
                            if let Err(err) = self.wgapi.lock().unwrap().remove_peer(&key) {
                                error!("Failed to delete peer: {err}");
                            }
                        }
                        Err(err) => {
                            error!(
                                "Failed to parse public key of peer {} to delete: {err}",
                                peer_config.pubkey
                            );
                        }
                    }
                }
                // UpdateType::Create, UpdateType::Modify
                else {
                    debug!(
                        "Updating peer {peer_config:?}, update type: {}",
                        update.update_type
                    );
                    match validate_peer(&peer_config) {
                        Ok(peer) => {
                            self.peers.insert(peer_config.pubkey.clone(), peer_config);
                            if let Err(err) = self
                                .wgapi
                                .lock()
                                .expect("Failed to lock Gateway::wgapi to configure peer")
                                .configure_peer(&peer)
                            {
                                error!("Failed to update peer: {err}");
                            }
                        }
                        Err(err) => {
                            error!("{err}");
                            if let PeerError::InvalidPresharedKey { public_key, .. } = err
                                && self.peers.remove(&peer_config.pubkey).is_some()
                                && let Err(err) = self
                                    .wgapi
                                    .lock()
                                    .expect("Failed to lock Gateway::wgapi to remove peer")
                                    .remove_peer(&public_key)
                            {
                                error!("Failed to delete peer: {err}");
                            }
                        }
                    }
                }
            }
            Some(update::Update::FirewallConfig(config)) => {
                if self.config.disable_firewall_management {
                    debug!(
                        "Received firewall config update, but firewall management is disabled. \
                        Skipping processing this update: {config:?}"
                    );
                    return;
                }

                debug!("Applying received firewall configuration: {config:?}");
                let config_str = format!("{config:?}");
                match FirewallConfig::from_proto(config) {
                    Ok(new_firewall_config) => {
                        debug!(
                            "Parsed the received firewall configuration: {new_firewall_config:?}, \
                            processing it and applying changes"
                        );
                        if let Err(err) = self.process_firewall_changes(Some(&new_firewall_config))
                        {
                            error!("Failed to process received firewall configuration: {err}");
                        }
                    }
                    Err(err) => {
                        error!(
                            "Failed to parse received firewall configuration: {err}. \
                            Configuration: {config_str}"
                        );
                    }
                }
            }
            Some(update::Update::DisableFirewall(())) => {
                if self.config.disable_firewall_management {
                    debug!(
                        "Received firewall disable request, but firewall management is disabled. \
                        Skipping processing this update"
                    );
                    return;
                }

                debug!("Disabling firewall configuration");
                if let Err(err) = self.process_firewall_changes(None) {
                    error!("Failed to disable firewall configuration: {err}");
                }
            }
            _ => warn!("Unsupported kind of update: {update:?}"),
        }
    }
}

/// Gather WireGuard statistics and send them to Core through gRPC.
pub async fn run_stats(gateway: Arc<Mutex<Gateway>>, period: Duration) {
    // Helper map to track if peer data is actually changing to avoid sending duplicate stats.
    let mut peer_map = HashMap::new();
    let mut interval = interval(period);
    let mut id = 1;
    loop {
        // Wait until next iteration.
        interval.tick().await;

        // FIXME: the whole thread should only run when core is connected
        // Skip stats if not connected.
        if !gateway
            .lock()
            .expect("Stats thread failed to lock gateway")
            .connected
            .load(Ordering::Relaxed)
        {
            debug!("Gateway disconnected, skipping stats collection");
            continue;
        }

        debug!("Obtaining peer statistics from WireGuard");
        let result = gateway
            .lock()
            .expect("gateway mutex poison")
            .wgapi
            .lock()
            .expect("wgapi mutex poison")
            .read_interface_data();
        match result {
            Ok(host) => {
                let peers = host.peers;
                debug!(
                    "Found {} peers configured on WireGuard interface",
                    peers.len()
                );
                // Filter out never connected peers.
                for peer in peers.into_values().filter(|p| {
                    p.last_handshake
                        .is_some_and(|last_hs| last_hs != SystemTime::UNIX_EPOCH)
                }) {
                    let has_changed = match peer_map.get(&peer.public_key) {
                        Some(last_peer) => *last_peer != peer,
                        None => true,
                    };
                    if has_changed {
                        peer_map.insert(peer.public_key.clone(), peer.clone());
                        let payload = core_request::Payload::PeerStats((&peer).into());
                        let message = CoreRequest {
                            id,
                            payload: Some(payload),
                        };
                        id += 1;
                        gateway
                            .lock()
                            .expect("gateway mutex poison")
                            .send_to_client(&message);
                        debug!("Sent statistics for peer {}", peer.public_key);
                    } else {
                        debug!(
                            "Statistics for peer {} have not changed. Skipping.",
                            peer.public_key
                        );
                    }
                }
            }
            Err(err) => error!("Failed to retrieve WireGuard interface statistics: {err}"),
        }
    }
}

/// Collect connection monitoring events and periodically send them to Core through gRPC.
///
/// Events are sent every `period`, with similar events observed within it merged into one; events
/// observed while Core is disconnected are discarded.
pub async fn run_connection_events(gateway: Arc<Mutex<Gateway>>, period: Duration) {
    let (mut events, connected) = {
        let gateway = gateway.lock().expect("gateway mutex poison");
        (
            gateway.connection_events().subscribe(),
            Arc::clone(&gateway.connected),
        )
    };
    let mut aggregator = Aggregator::default();
    let mut interval = interval(period);
    let mut id = 1;
    loop {
        tokio::select! {
            result = events.recv() => match result {
                Ok(event) => {
                    if connected.load(Ordering::Relaxed) {
                        aggregator.add(event);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(count)) => {
                    warn!("Dropped {count} connection events that were not sent to Core in time");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = interval.tick() => {
                let batch = aggregator.take();
                if batch.is_empty() {
                    continue;
                }
                // Hold the gateway lock only to obtain the sender.
                let Some(tx) = gateway.lock().expect("gateway mutex poison").client_tx.clone()
                else {
                    debug!("Core disconnected, discarding {} connection events", batch.len());
                    continue;
                };
                let count = batch.len();
                for chunk in batch.chunks(CONNECTION_EVENTS_PER_MESSAGE) {
                    let message = CoreRequest {
                        id,
                        payload: Some(core_request::Payload::ConnectionEvents(ConnectionEvents {
                            events: chunk.iter().map(Into::into).collect(),
                        })),
                    };
                    id += 1;
                    if tx.send(Ok(message)).is_err() {
                        warn!("Failed to send connection events to Core");
                        break;
                    }
                }
                debug!("Sent {count} connection events to Core");
            }
        }
    }
}
