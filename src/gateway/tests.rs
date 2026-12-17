use std::{
    net::{IpAddr, Ipv4Addr},
    slice::from_ref,
};

#[cfg(not(any(target_os = "macos", target_os = "netbsd")))]
use defguard_wireguard_rs::Kernel;
#[cfg(any(target_os = "macos", target_os = "netbsd"))]
use defguard_wireguard_rs::Userspace;
use defguard_wireguard_rs::WGApi;
use ipnetwork::{IpNetwork, Ipv4Network};

use super::*;
use crate::{
    enterprise::firewall::{Address, FirewallRule, Policy, Port, Protocol},
    tests::mock_wgapi::StatefulMockWgApi,
};

#[cfg(any(target_os = "macos", target_os = "netbsd"))]
type WG = WGApi<Userspace>;
#[cfg(not(any(target_os = "macos", target_os = "netbsd")))]
type WG = WGApi<Kernel>;

#[tokio::test]
async fn test_delete_ignores_invalid_preshared_key() {
    let mock = StatefulMockWgApi::new();
    let configured = Arc::clone(&mock.configured_peers);
    let removed = Arc::clone(&mock.removed_peers);
    let mut gateway = Gateway::new(Config::default(), mock).unwrap();
    let peer = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        ..Default::default()
    };
    gateway.handle_updates(Update {
        update_type: UpdateType::Create.into(),
        update: Some(update::Update::Peer(peer.clone())),
        ..Default::default()
    });
    gateway.handle_updates(Update {
        update_type: UpdateType::Delete.into(),
        update: Some(update::Update::Peer(Peer {
            preshared_key: Some("not base64!".into()),
            ..peer.clone()
        })),
        ..Default::default()
    });

    assert!(gateway.peers.is_empty());
    assert_eq!(configured.lock().unwrap().len(), 1);
    let removed = removed.lock().unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].to_string(), peer.pubkey);
}

#[tokio::test]
async fn test_valid_peer_modify_is_applied_and_stored() {
    let mock = StatefulMockWgApi::new();
    let configured = Arc::clone(&mock.configured_peers);
    let removed = Arc::clone(&mock.removed_peers);
    let mut gateway = Gateway::new(Config::default(), mock).unwrap();
    let original = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        ..Default::default()
    };
    gateway.handle_updates(Update {
        update_type: UpdateType::Create.into(),
        update: Some(update::Update::Peer(original.clone())),
        ..Default::default()
    });
    let modified = Peer {
        preshared_key: Some("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into()),
        allowed_ips: vec!["10.0.0.2/32".into()],
        keepalive_interval: Some(25),
        ..original
    };
    gateway.handle_updates(Update {
        update_type: UpdateType::Modify.into(),
        update: Some(update::Update::Peer(modified.clone())),
        ..Default::default()
    });

    assert_eq!(gateway.peers.len(), 1);
    assert_eq!(gateway.peers.get(&modified.pubkey), Some(&modified));
    let configured = configured.lock().unwrap();
    assert_eq!(configured.len(), 2);
    assert_eq!(configured[1].public_key.to_string(), modified.pubkey);
    assert_eq!(
        configured[1].preshared_key.as_ref().unwrap().to_string(),
        modified.preshared_key.unwrap()
    );
    assert_eq!(configured[1].persistent_keepalive_interval, Some(25));
    assert_eq!(configured[1].allowed_ips[0].to_string(), "10.0.0.2/32");
    assert!(removed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_invalid_public_key_modify_leaves_existing_peer_unchanged() {
    let mock = StatefulMockWgApi::new();
    let configured = Arc::clone(&mock.configured_peers);
    let removed = Arc::clone(&mock.removed_peers);
    let mut gateway = Gateway::new(Config::default(), mock).unwrap();
    let peer = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        ..Default::default()
    };
    gateway.handle_updates(Update {
        update_type: UpdateType::Create.into(),
        update: Some(update::Update::Peer(peer.clone())),
        ..Default::default()
    });
    gateway.handle_updates(Update {
        update_type: UpdateType::Modify.into(),
        update: Some(update::Update::Peer(Peer {
            pubkey: "invalid!".into(),
            ..Default::default()
        })),
        ..Default::default()
    });

    assert_eq!(gateway.peers.len(), 1);
    assert_eq!(gateway.peers.get(&peer.pubkey), Some(&peer));
    assert_eq!(configured.lock().unwrap().len(), 1);
    assert!(removed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_invalid_psk_modify_removes_existing_peer() {
    let mock = StatefulMockWgApi::new();
    let configured = Arc::clone(&mock.configured_peers);
    let removed = Arc::clone(&mock.removed_peers);
    let mut gateway = Gateway::new(Config::default(), mock).unwrap();
    let peer = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        preshared_key: Some("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into()),
        ..Default::default()
    };
    gateway.handle_updates(Update {
        update_type: UpdateType::Create.into(),
        update: Some(update::Update::Peer(peer.clone())),
        ..Default::default()
    });
    assert_eq!(gateway.peers.get(&peer.pubkey), Some(&peer));
    assert_eq!(configured.lock().unwrap().len(), 1);

    let invalid = Peer {
        preshared_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
        ..peer.clone()
    };
    gateway.handle_updates(Update {
        update_type: UpdateType::Modify.into(),
        update: Some(update::Update::Peer(invalid)),
        ..Default::default()
    });

    assert!(gateway.peers.is_empty());
    assert_eq!(configured.lock().unwrap().len(), 1);
    let removed = removed.lock().unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].to_string(), peer.pubkey);
}

#[tokio::test]
async fn test_invalid_peer_create_is_not_applied() {
    let mock = StatefulMockWgApi::new();
    let configured = Arc::clone(&mock.configured_peers);
    let removed = Arc::clone(&mock.removed_peers);
    let mut gateway = Gateway::new(Config::default(), mock).unwrap();
    let peer = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        preshared_key: Some("not base64!".into()),
        ..Default::default()
    };

    gateway.handle_updates(Update {
        update_type: UpdateType::Create.into(),
        update: Some(update::Update::Peer(peer)),
        ..Default::default()
    });

    assert!(gateway.peers.is_empty());
    assert!(configured.lock().unwrap().is_empty());
    assert!(removed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_full_configuration_applies_only_valid_peers_once() {
    let mock = StatefulMockWgApi::new();
    let configurations = Arc::clone(&mock.interface_configurations);
    let mut config = Config::default();
    config.disable_firewall_management = true;
    let mut gateway = Gateway::new(config, mock).unwrap();
    let with_psk = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        preshared_key: Some("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".into()),
        allowed_ips: vec!["10.0.0.2/32".into()],
        keepalive_interval: Some(25),
    };
    let without_psk = Peer {
        pubkey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
        allowed_ips: vec!["10.0.0.3/32".into()],
        ..Default::default()
    };
    let invalid_public_key = Peer {
        pubkey: "invalid!".into(),
        ..Default::default()
    };
    let invalid_psk = Peer {
        pubkey: "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=".into(),
        preshared_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
        ..Default::default()
    };
    let configuration = Configuration {
        name: "wg0".into(),
        private_key: "private-key".into(),
        port: 51820,
        peers: vec![
            with_psk.clone(),
            invalid_public_key,
            without_psk.clone(),
            invalid_psk,
        ],
        addresses: vec!["10.0.0.1/24".into()],
        mtu: 1420,
        ..Default::default()
    };

    gateway.configure(configuration.clone()).unwrap();
    {
        let calls = configurations.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "wg0");
        assert_eq!(calls[0].port, 51820);
        assert_eq!(calls[0].peers.len(), 2);
        assert_eq!(calls[0].peers[0].public_key.to_string(), with_psk.pubkey);
        assert_eq!(
            calls[0].peers[0]
                .preshared_key
                .as_ref()
                .unwrap()
                .to_string(),
            with_psk.preshared_key.clone().unwrap()
        );
        assert_eq!(calls[0].peers[0].persistent_keepalive_interval, Some(25));
        assert_eq!(calls[0].peers[1].public_key.to_string(), without_psk.pubkey);
        assert!(calls[0].peers[1].preshared_key.is_none());
    }
    assert_eq!(gateway.peers.len(), 2);
    assert_eq!(gateway.peers.get(&with_psk.pubkey), Some(&with_psk));
    assert_eq!(gateway.peers.get(&without_psk.pubkey), Some(&without_psk));

    gateway.configure(configuration).unwrap();
    assert_eq!(configurations.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_configuration_comparison() {
    let old_config = InterfaceConfiguration {
        name: "gateway".to_string(),
        private_key: "FGqcPuaSlGWC2j50TBA4jHgiefPgQQcgTNLwzKUzBS8=".to_string(),
        addresses: vec!["10.6.1.1/24".parse().unwrap()],
        port: 50051,
        mtu: 1420,
        fwmark: 0,
    };

    let old_peers = vec![
        Peer {
            pubkey: "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.3/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];
    let old_peers_map = old_peers
        .clone()
        .into_iter()
        .map(|peer| (peer.pubkey.clone(), peer))
        .collect();

    let wgapi = WG::new("wg0").unwrap();
    let config = Config::default();
    let gateway = Gateway {
        config,
        interface_configuration: Some(old_config.clone()),
        peers: old_peers_map,
        wgapi: Arc::new(Mutex::new(wgapi)),
        firewall_config: None,
        connected: Arc::new(AtomicBool::new(false)),
        client_tx: None,
        tls_config: None,
        connection_events: broadcast::channel(1).0,
        connection_monitoring: false,
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
        connection_monitor: None,
    };

    // new config is the same
    let new_config = old_config.clone();
    let new_peers = old_peers.clone();
    assert!(!gateway.is_interface_config_changed(&new_config, &new_peers));

    // only interface config is different
    let new_config = InterfaceConfiguration {
        name: "gateway".to_string(),
        private_key: "FGqcPuaSlGWC2j50TBA4jHgiefPgQQcgTNLwzKUzBS8=".to_string(),
        addresses: vec!["10.6.1.2/24".parse().unwrap()],
        port: 50051,
        mtu: 1420,
        fwmark: 0,
    };
    let new_peers = old_peers.clone();
    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer was removed
    let new_config = old_config.clone();
    let mut new_peers = old_peers.clone();
    new_peers.pop();

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer was added
    let new_config = old_config.clone();
    let mut new_peers = old_peers.clone();
    new_peers.push(Peer {
        pubkey: "VOCXuGWKz3PcdFba8pl7bFO/W4OG8sPet+w9Eb1LECk=".to_string(),
        allowed_ips: vec!["10.6.1.4/24".to_string()],
        preshared_key: None,
        keepalive_interval: None,
    });

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer pubkey changed
    let new_config = old_config.clone();
    let new_peers = vec![
        Peer {
            pubkey: "VOCXuGWKz3PcdFba8pl7bFO/W4OG8sPet+w9Eb1LECk=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.3/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer IP changed
    let new_config = old_config.clone();
    let new_peers = vec![
        Peer {
            pubkey: "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.4/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer preshared key changed
    let new_config = old_config.clone();
    let new_peers = vec![
        Peer {
            pubkey: "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: Some("VGhpc2lzdGhlcGFzc3dvcmQzMWNoYXJhY3RlcnNsbwo=".into()),
            keepalive_interval: None,
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.4/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));

    // peer keepalive interval changed
    let new_config = old_config.clone();
    let new_peers = vec![
        Peer {
            pubkey: "+Oj0nZZ3iVH9WvKU9gM2eajJqY0hnzN5PkI4bvblgWo=".to_string(),
            allowed_ips: vec!["10.6.1.2/24".to_string()],
            preshared_key: Some("VGhpc2lzdGhlcGFzc3dvcmQzMWNoYXJhY3RlcnNsbwo=".into()),
            keepalive_interval: Some(15),
        },
        Peer {
            pubkey: "m7ZxDjk4sjpzgowerQqycBvOz2n/nkswCdv24MEYVGA=".to_string(),
            allowed_ips: vec!["10.6.1.4/24".to_string()],
            preshared_key: None,
            keepalive_interval: None,
        },
    ];

    assert!(gateway.is_interface_config_changed(&new_config, &new_peers));
}

#[tokio::test]
async fn test_firewall_rules_comparison() {
    let rule1 = FirewallRule {
        comment: Some("Rule 1".to_string()),
        destination_addrs: vec![Address::Network(
            IpNetwork::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32).unwrap(),
        )],
        destination_ports: vec![Port::Single(80)],
        id: 1,
        verdict: Policy::Allow,
        protocols: vec![Protocol::Tcp],
        source_addrs: vec![Address::Network(
            IpNetwork::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 32).unwrap(),
        )],
        ipv4: true,
    };

    let rule2 = FirewallRule {
        comment: Some("Rule 2".to_string()),
        destination_addrs: vec![Address::Network(
            IpNetwork::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 32).unwrap(),
        )],
        destination_ports: vec![Port::Single(443)],
        id: 2,
        verdict: Policy::Allow,
        protocols: vec![Protocol::Tcp],
        source_addrs: vec![Address::Network(
            IpNetwork::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 32).unwrap(),
        )],
        ipv4: true,
    };

    let rule3 = FirewallRule {
        comment: Some("Rule 3".to_string()),
        destination_addrs: vec![Address::Network(IpNetwork::V4(
            Ipv4Network::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap(),
        ))],
        destination_ports: vec![Port::Range(1000, 2000)],
        id: 3,
        verdict: Policy::Deny,
        protocols: vec![Protocol::Udp],
        source_addrs: vec![Address::Network(IpNetwork::V4(
            Ipv4Network::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
        ))],
        ipv4: true,
    };

    let config1 = FirewallConfig {
        rules: vec![rule1.clone(), rule2.clone()],
        default_policy: Policy::Allow,
        snat_bindings: Vec::new(),
    };

    let config_empty = FirewallConfig {
        rules: Vec::new(),
        default_policy: Policy::Allow,
        snat_bindings: Vec::new(),
    };

    let wgapi = WG::new("wg0").unwrap();
    let config = Config::default();
    let mut gateway = Gateway {
        config,
        interface_configuration: None,
        peers: HashMap::new(),
        wgapi: Arc::new(Mutex::new(wgapi)),
        firewall_config: None,
        connected: Arc::new(AtomicBool::new(false)),
        client_tx: None,
        tls_config: None,
        connection_events: broadcast::channel(1).0,
        connection_monitoring: false,
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
        connection_monitor: None,
    };

    // Gateway has no firewall config, new rules are empty
    gateway.firewall_config = None;
    assert!(gateway.have_firewall_rules_changed(&[]));

    // Gateway has no firewall config, but new rules exist
    gateway.firewall_config = None;
    assert!(gateway.have_firewall_rules_changed(from_ref(&rule1)));

    // Gateway has firewall config, with empty rules list
    gateway.firewall_config = Some(config1.clone());
    assert!(gateway.have_firewall_rules_changed(&[]));

    // Gateway has firewall config, new rules have different length
    gateway.firewall_config = Some(config1.clone());
    assert!(gateway.have_firewall_rules_changed(from_ref(&rule1)));

    // Gateway has firewall config, new rules have different content
    gateway.firewall_config = Some(config1.clone());
    assert!(gateway.have_firewall_rules_changed(&[rule1.clone(), rule3.clone()]));

    // Gateway has firewall config, new rules are identical
    gateway.firewall_config = Some(config1.clone());
    assert!(!gateway.have_firewall_rules_changed(&[rule1.clone(), rule2.clone()]));

    // Gateway has empty firewall config, new rules exist
    gateway.firewall_config = Some(config_empty.clone());
    assert!(gateway.have_firewall_rules_changed(from_ref(&rule1)));

    // Both configs are empty
    gateway.firewall_config = Some(config_empty);
    assert!(!gateway.have_firewall_rules_changed(&[]));
}

#[tokio::test]
async fn test_firewall_config_comparison() {
    let config1 = FirewallConfig {
        rules: Vec::new(),
        default_policy: Policy::Allow,
        snat_bindings: Vec::new(),
    };

    let config2 = FirewallConfig {
        rules: Vec::new(),
        default_policy: Policy::Deny,
        snat_bindings: Vec::new(),
    };

    let config3 = FirewallConfig {
        rules: Vec::new(),
        default_policy: Policy::Allow,
        snat_bindings: Vec::new(),
    };

    let wgapi = WG::new("wg0").unwrap();
    let config = Config::default();
    let mut gateway = Gateway {
        config,
        interface_configuration: None,
        peers: HashMap::new(),
        wgapi: Arc::new(Mutex::new(wgapi)),
        firewall_config: None,
        connected: Arc::new(AtomicBool::new(false)),
        client_tx: None,
        tls_config: None,
        connection_events: broadcast::channel(1).0,
        connection_monitoring: false,
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
        connection_monitor: None,
    };
    // Gateway has no config
    gateway.firewall_config = None;
    assert!(gateway.has_firewall_config_changed(&config1));

    // Gateway has config, new config has different default_policy
    gateway.firewall_config = Some(config1.clone());
    assert!(gateway.has_firewall_config_changed(&config2));

    // Gateway has config, new config is identical
    gateway.firewall_config = Some(config1.clone());
    assert!(!gateway.has_firewall_config_changed(&config3));

    // Rules are not being ignored
    let config4 = FirewallConfig {
        rules: vec![FirewallRule {
            comment: None,
            destination_addrs: Vec::new(),
            destination_ports: Vec::new(),
            id: 0,
            verdict: Policy::Allow,
            protocols: Vec::new(),
            source_addrs: Vec::new(),
            ipv4: true,
        }],
        default_policy: Policy::Allow,
        snat_bindings: Vec::new(),
    };
    gateway.firewall_config = Some(config1);
    assert!(gateway.has_firewall_config_changed(&config4));

    // Rule IP versions are not being ignored
    let config5 = FirewallConfig {
        rules: vec![FirewallRule {
            comment: None,
            destination_addrs: Vec::new(),
            destination_ports: Vec::new(),
            id: 0,
            verdict: Policy::Allow,
            protocols: Vec::new(),
            source_addrs: Vec::new(),
            ipv4: false,
        }],
        default_policy: Policy::Allow,
        snat_bindings: Vec::new(),
    };
    gateway.firewall_config = Some(config4);
    assert!(gateway.has_firewall_config_changed(&config5));
}

/// The Gateway collects connection events only while Core asks for it, this host does not opt
/// out, and firewall management is on.
#[test]
fn test_connection_monitoring_follows_core_and_local_config() {
    let supported = cfg!(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "macos"
    ));
    let mut gateway = Gateway::new(Config::default(), WG::new("wg0").unwrap()).unwrap();
    assert!(!gateway.connection_monitor_enabled());
    assert!(!gateway.connection_monitor_changed());

    gateway.connection_monitoring = true;
    assert_eq!(gateway.connection_monitor_enabled(), supported);
    assert_eq!(gateway.connection_monitor_changed(), supported);

    gateway.config.disable_connection_monitor = true;
    assert!(!gateway.connection_monitor_enabled());
    assert!(!gateway.connection_monitor_changed());

    gateway.config.disable_connection_monitor = false;
    gateway.config.disable_firewall_management = true;
    assert!(!gateway.connection_monitor_enabled());
}

/// `configure()` keeps Core's connection monitoring request, while disabled firewall management
/// keeps the Gateway from collecting.
#[test]
fn test_configure_stores_core_connection_monitoring_request() {
    let mut config = Config::default();
    config.disable_firewall_management = true;
    let mut gateway = Gateway::new(config, StatefulMockWgApi::new()).unwrap();

    for requested in [true, false] {
        gateway
            .configure(Configuration {
                name: "wg0".into(),
                private_key: "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abC=".into(),
                port: 51820,
                addresses: vec!["10.0.0.1/24".into()],
                mtu: 1420,
                connection_monitoring: requested,
                ..Configuration::default()
            })
            .unwrap();
        assert_eq!(gateway.connection_monitoring, requested);
        assert!(!gateway.connection_monitor_enabled());
    }
}
