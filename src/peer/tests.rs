use super::{accept_peers, validate_peer};
use crate::proto::gateway::Peer;

#[test]
fn test_accepts_valid_peers_in_order_and_rejects_invalid_peers() {
    let first = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        ..Default::default()
    };
    let invalid = Peer {
        pubkey: "bad!".into(),
        ..Default::default()
    };
    let second = Peer {
        pubkey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
        ..Default::default()
    };
    let accepted = accept_peers(vec![first.clone(), invalid, second.clone()]);
    assert_eq!(accepted.proto, vec![first.clone(), second.clone()]);
    assert_eq!(
        accepted
            .wireguard
            .iter()
            .map(|peer| peer.public_key.to_string())
            .collect::<Vec<_>>(),
        vec![first.pubkey, second.pubkey]
    );
}

#[test]
fn test_rejects_invalid_public_keys_with_bounded_escaped_errors() {
    let cases = [
        ("not base64!".to_string(), "not valid base64"),
        ("AQ==".to_string(), "decodes to 1 bytes, expected 32"),
        ("ab".repeat(32), "decodes to 48 bytes, expected 32"),
    ];
    for (input, reason) in cases {
        let peer = Peer {
            pubkey: input.clone(),
            ..Default::default()
        };
        let error = validate_peer(&peer).unwrap_err().to_string();
        assert!(error.contains(&format!("{input:?}")));
        assert!(error.contains(reason));
        assert!(!error.contains('\n'));
    }
    let peer = Peer {
        pubkey: format!("{}\nbEXCLUDED_SUFFIX", "a".repeat(62)),
        ..Default::default()
    };
    let error = validate_peer(&peer).unwrap_err().to_string();
    assert!(error.contains(&format!("\"{}\\nb\"", "a".repeat(62))));
    assert!(!error.contains("EXCLUDED_SUFFIX"));
    assert!(!error.contains('\n'));

    let peer = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF=".into(),
        ..Default::default()
    };
    assert!(validate_peer(&peer).is_err());
}

#[test]
fn test_rejects_invalid_preshared_keys_without_disclosing_them() {
    let public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    for (psk, reason) in [
        ("secret!", "not valid base64"),
        ("c2VjcmV0", "decodes to 6 bytes, expected 32"),
        (
            "abababababababababababababababababababababababababababababababab",
            "decodes to 48 bytes, expected 32",
        ),
        ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "all zeros"),
        (
            "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgJ=",
            "not valid base64",
        ),
    ] {
        let peer = Peer {
            pubkey: public_key.into(),
            preshared_key: Some(psk.into()),
            ..Default::default()
        };
        let error = validate_peer(&peer).unwrap_err().to_string();
        assert!(error.contains(public_key));
        assert!(error.contains(reason));
        assert!(!error.contains(psk));
    }
}

#[test]
fn test_accepts_peer_with_preshared_key_and_configuration() {
    let peer = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        preshared_key: Some("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into()),
        allowed_ips: vec!["10.0.0.0/24".into(), "invalid".into()],
        keepalive_interval: Some(25),
    };

    let validated = validate_peer(&peer).unwrap();
    assert_eq!(
        validated.preshared_key.unwrap().to_string(),
        peer.preshared_key.unwrap()
    );
    assert_eq!(validated.allowed_ips.len(), 1);
    assert_eq!(validated.allowed_ips[0].to_string(), "10.0.0.0/24");
    assert_eq!(validated.persistent_keepalive_interval, Some(25));
}

#[test]
fn test_accepts_peer_without_preshared_key() {
    let peer = Peer {
        pubkey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        ..Default::default()
    };

    let validated = validate_peer(&peer).unwrap();
    assert_eq!(validated.public_key.to_string(), peer.pubkey);
    assert!(validated.preshared_key.is_none());
}
