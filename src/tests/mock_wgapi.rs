use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use defguard_wireguard_rs::{
    InterfaceConfiguration, WireguardInterfaceApi, dns::DnsConfig, error::WireguardInterfaceError,
    host::Host, key::Key, net::IpAddrMask, peer::Peer as WgPeer,
};

/// A minimal no-op WireGuard API implementation for use in tests.
///
/// All operations return an error - the gateway warns and continues on
/// interface creation failure, and no other WireGuard operations are invoked
/// during the mTLS handshake tests.
pub(crate) struct NullWgApi;

impl WireguardInterfaceApi for NullWgApi {
    fn create_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface(
            "test: no WireGuard available".into(),
        ))
    }

    fn assign_address(&self, _address: &IpAddrMask) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    fn configure_peer_routing(&self, _peers: &[WgPeer]) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    fn configure_interface(
        &self,
        _config: &InterfaceConfiguration,
    ) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    #[cfg(not(target_os = "windows"))]
    fn remove_interface(&self) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    #[cfg(target_os = "windows")]
    fn remove_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    fn configure_peer(&self, _peer: &WgPeer) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    fn remove_peer(&self, _peer_pubkey: &Key) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    fn read_interface_data(&self) -> Result<Host, WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    fn configure_dns(
        &self,
        _dns: &[IpAddr],
        _search_domains: &[&str],
    ) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface("test".into()))
    }

    fn set_dns(&self, _: &DnsConfig<'_>) -> Result<(), WireguardInterfaceError> {
        Err(WireguardInterfaceError::Interface(
            "test: no DNS available".into(),
        ))
    }
}

/// A mock WireGuard API that tracks whether the interface exists.
///
/// Used to reproduce the bug where `purge()` removes the interface, then
/// `configure()` tries to configure a non-existent device and gets `NoDevice`.
pub(crate) struct StatefulMockWgApi {
    interface_exists: AtomicBool,
    pub(crate) interface_configurations: Arc<Mutex<Vec<InterfaceConfiguration>>>,
    pub(crate) configured_peers: Arc<Mutex<Vec<WgPeer>>>,
    pub(crate) removed_peers: Arc<Mutex<Vec<Key>>>,
}

impl StatefulMockWgApi {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            interface_exists: AtomicBool::new(true),
            interface_configurations: Arc::new(Mutex::new(Vec::new())),
            configured_peers: Arc::new(Mutex::new(Vec::new())),
            removed_peers: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl WireguardInterfaceApi for StatefulMockWgApi {
    fn create_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        self.interface_exists.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn assign_address(&self, _address: &IpAddrMask) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }

    fn configure_peer_routing(&self, _peers: &[WgPeer]) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }

    fn configure_interface(
        &self,
        config: &InterfaceConfiguration,
    ) -> Result<(), WireguardInterfaceError> {
        if self.interface_exists.load(Ordering::Relaxed) {
            self.interface_configurations
                .lock()
                .unwrap()
                .push(config.clone());
            Ok(())
        } else {
            Err(WireguardInterfaceError::Interface("no such device".into()))
        }
    }

    #[cfg(not(target_os = "windows"))]
    fn remove_interface(&self) -> Result<(), WireguardInterfaceError> {
        self.interface_exists.store(false, Ordering::Relaxed);
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn remove_interface(&mut self) -> Result<(), WireguardInterfaceError> {
        self.interface_exists.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn configure_peer(&self, peer: &WgPeer) -> Result<(), WireguardInterfaceError> {
        self.configured_peers.lock().unwrap().push(peer.clone());
        Ok(())
    }

    fn remove_peer(&self, peer_pubkey: &Key) -> Result<(), WireguardInterfaceError> {
        self.removed_peers.lock().unwrap().push(peer_pubkey.clone());
        Ok(())
    }

    fn read_interface_data(&self) -> Result<Host, WireguardInterfaceError> {
        if self.interface_exists.load(Ordering::Relaxed) {
            Ok(Host::default())
        } else {
            Err(WireguardInterfaceError::ReadInterfaceError(
                "no such device".into(),
            ))
        }
    }

    fn configure_dns(
        &self,
        _dns: &[IpAddr],
        _search_domains: &[&str],
    ) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }

    fn set_dns(&self, _: &DnsConfig<'_>) -> Result<(), WireguardInterfaceError> {
        Ok(())
    }
}
