use std::str::FromStr;

use base64::{Engine, engine::general_purpose::STANDARD};
use defguard_wireguard_rs::{key::Key, net::IpAddrMask, peer::Peer};
use thiserror::Error;

use crate::proto;

#[derive(Debug, Error)]
pub(crate) enum KeyError {
    #[error("not valid base64")]
    NotBase64,
    #[error("decodes to {0} bytes, expected 32")]
    WrongLength(usize),
    #[error("all zeros")]
    AllZeros,
}

#[derive(Debug, Error)]
pub(crate) enum PeerError {
    #[error("invalid public key {received}: {reason}")]
    InvalidPublicKey { received: String, reason: KeyError },
    #[error("invalid preshared key for peer {public_key}: {reason}")]
    InvalidPresharedKey { public_key: Key, reason: KeyError },
}

fn decode_key(encoded: &str) -> Result<[u8; 32], KeyError> {
    STANDARD
        .decode(encoded)
        .map_err(|_| KeyError::NotBase64)?
        .try_into()
        .map_err(|bytes: Vec<u8>| KeyError::WrongLength(bytes.len()))
}

pub(crate) fn validate_peer(peer: &proto::gateway::Peer) -> Result<Peer, PeerError> {
    let key = decode_key(&peer.pubkey).map_err(|reason| PeerError::InvalidPublicKey {
        received: format!("{:?}", peer.pubkey.chars().take(64).collect::<String>()),
        reason,
    })?;
    let mut validated = Peer::new(Key::new(key));
    if let Some(psk) = &peer.preshared_key {
        let psk = decode_key(psk).map_err(|reason| PeerError::InvalidPresharedKey {
            public_key: validated.public_key.clone(),
            reason,
        })?;
        if psk == [0; 32] {
            return Err(PeerError::InvalidPresharedKey {
                public_key: validated.public_key,
                reason: KeyError::AllZeros,
            });
        }
        validated.preshared_key = Some(Key::new(psk));
    }
    validated.allowed_ips = peer
        .allowed_ips
        .iter()
        .filter_map(|entry| IpAddrMask::from_str(entry).ok())
        .collect();
    validated.persistent_keepalive_interval = peer
        .keepalive_interval
        .and_then(|interval| u16::try_from(interval).ok());
    Ok(validated)
}

pub(crate) struct AcceptedPeers {
    pub proto: Vec<proto::gateway::Peer>,
    pub wireguard: Vec<Peer>,
}

pub(crate) fn accept_peers(peers: Vec<proto::gateway::Peer>) -> AcceptedPeers {
    let mut accepted = AcceptedPeers {
        proto: Vec::new(),
        wireguard: Vec::new(),
    };
    for peer in peers {
        match validate_peer(&peer) {
            Ok(validated) => {
                accepted.proto.push(peer);
                accepted.wireguard.push(validated);
            }
            Err(err) => error!("{err}"),
        }
    }
    accepted
}

#[cfg(test)]
mod tests;
