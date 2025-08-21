// Copyright 2021-2025 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: Apache-2.0

use crate::encryption_key::{SurbEncryptionKey, SurbEncryptionKeyError, SurbEncryptionKeySize};
use nym_crypto::{generic_array::typenum::Unsigned, Digest};
use nym_sphinx_addressing::clients::Recipient;
use nym_sphinx_addressing::nodes::{
    NymNodeRoutingAddress, NymNodeRoutingAddressError, MAX_NODE_ADDRESS_UNPADDED_LEN,
};
use nym_sphinx_params::packet_sizes::PacketSize;
use nym_sphinx_params::{PacketType, ReplySurbKeyDigestAlgorithm};
use nym_sphinx_types::{
    NymPacket, SURBMaterial, SphinxError, HEADER_SIZE, NODE_ADDRESS_LENGTH, SURB,
    X25519_WITH_EXPLICIT_PAYLOAD_KEYS_VERSION,
};
use crate::requests::InvalidReplyRequestError;

use nym_crypto;
use bs58;
use std::collections::hash_map::Entry;
use nym_topology::{NymRouteProvider, NymTopologyError};
use rand::{CryptoRng, RngCore};
use serde::de::{Error as SerdeError, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::{self, Formatter};
use std::time::Duration;
use thiserror::Error;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use once_cell::sync::Lazy;
pub const PUBLIC_KEY_LENGTH: usize = 32;

// Change map key from AnonymousSenderTag to Vec<u8>
static ANONYMOUS_SURB_MAP: Lazy<Mutex<HashMap<[u8; PUBLIC_KEY_LENGTH], Vec<SurbWithMac>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
#[derive(Debug, Error)]
pub enum ReplySurbError {
    #[error("did not receive enough data to recover a reply SURB")]
    TooShort,

    #[error("tried to use reply SURB with an unpadded message")]
    UnpaddedMessageError,

    #[error("reply SURB is incorrectly formatted: {0}")]
    MalformedStringError(#[from] bs58::decode::Error),

    #[error("failed to recover reply SURB from bytes: {0}")]
    RecoveryError(#[from] SphinxError),

    #[error("failed to validate the first hop address of the recovered reply SURB: {0}")]
    MalformedSurbFirstHop(#[from] NymNodeRoutingAddressError),

    #[error("failed to recover reply SURB encryption key from bytes: {0}")]
    InvalidEncryptionKeyData(#[from] SurbEncryptionKeyError),
}

#[derive(Debug,Clone)]
pub struct ReplySurb {
    pub(crate) surb: SURB,
    pub(crate) encryption_key: SurbEncryptionKey,
}

#[derive(Debug)]

pub struct SurbWithMac {
    pub surb: ReplySurb,
    pub mac: nym_crypto::asymmetric::ed25519::Signature, // placeholder MAC
    }
impl SurbWithMac {
    pub fn get_size(&self) -> usize {
        self.to_bytes().len()
    }
pub fn to_bytes(&self) -> Vec<u8> {
    let surb_bytes = self.surb.to_bytes();
    let mac_bytes = self.mac.to_bytes();


    let mut bytes = Vec::new();

    let surb_len = surb_bytes.len() as u16;
    bytes.extend_from_slice(&surb_len.to_be_bytes());
    bytes.extend(&surb_bytes);

    let mac_len = mac_bytes.len() as u16;
    bytes.extend_from_slice(&mac_len.to_be_bytes());
    bytes.extend(&mac_bytes);


    bytes
}


pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidReplyRequestError> {
    if bytes.len() < 4 {
        println!("[-] Error: Too short to even contain lengths.");
        return Err(InvalidReplyRequestError::RequestTooShortToDeserialize);
    }

    let surb_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    println!("[*] Parsed SURB length: {}", surb_len);

    let surb_start = 2;
    let surb_end = surb_start + surb_len;

    if bytes.len() < surb_end + 2 {
        println!(
            "[-] Error: Not enough bytes for MAC length. Total bytes: {}, Required: {}",
            bytes.len(),
            surb_end + 2
        );
        return Err(InvalidReplyRequestError::RequestTooShortToDeserialize);
    }

    let mac_len = u16::from_be_bytes([bytes[surb_end], bytes[surb_end + 1]]) as usize;
    println!("[*] Parsed MAC length: {}", mac_len);

    let mac_start = surb_end + 2;
    let mac_end = mac_start + mac_len;

    if bytes.len() < mac_end {
        println!(
            "[-] Error: Not enough bytes for MAC data. Total bytes: {}, Required: {}",
            bytes.len(),
            mac_end
        );
        return Err(InvalidReplyRequestError::RequestTooShortToDeserialize);
    }
    //FOR A REASON, 16 BYTES ARE ADDED EXTRA. I SHOULD ASK MY PROFESSOR
    //I should put a checcking condition if surb_start+16<surbe
    let surb_bytes = &bytes[surb_start..surb_end];
    let mac_bytes = &bytes[mac_start..mac_end];

    println!("[*] Deserializing SURB from {} to {}", surb_start, surb_end);
    println!("[*] Deserializing Signature from {} to {}", mac_start, mac_end);

    let surb = ReplySurb::from_bytes(surb_bytes)?;
    let mac = nym_crypto::asymmetric::ed25519::Signature::from_bytes(mac_bytes)
        .map_err(|e| {
            println!("[-] Failed to parse MAC signature: {:?}", e);
            InvalidReplyRequestError::InvalidMacSignature
        })?;

    println!("[*] Successfully deserialized SurbWithMac");

    Ok(SurbWithMac { surb, mac })
}

}

/* 

pub fn attach_mac_to_surbs(
    reply_surbs: Vec<ReplySurb>,
    key_pair: &nym_crypto::asymmetric::ed25519::KeyPair,
) -> Vec<SurbWithMac> {
    println!("[*] attach_mac_to_surbs");
    println!("[*]Public key {}",key_pair.public_key());

    reply_surbs
        .into_iter()
        .map(|surb: ReplySurb| {
            // Serialize SURB
            let serialized: Vec<u8> = surb.surb.to_bytes();
            println!("[*] Serialized SURB ({} bytes): {:?}", serialized.len(), serialized);

            // Sign with private key
            let mac: nym_crypto::asymmetric::ed25519::Signature = key_pair.private_key().sign(&serialized);
            println!("[*] MAC Signature ({} bytes): {:?}", mac.to_bytes().len(), mac.to_bytes());

            // Verify using public key (debug only)
            let is_valid = key_pair.public_key().verify(&serialized, &mac).is_ok();
            println!(
                "[*] Verification with public key: {}",
                if is_valid { "SUCCESS" } else { "FAILURE" }
            );

            SurbWithMac { surb, mac }
        })
        .collect()
}
*/
pub fn attach_mac_to_surbs(
    reply_surbs: Vec<ReplySurb>,
    key_pair: &nym_crypto::asymmetric::ed25519::KeyPair,
) -> Vec<SurbWithMac> {
    println!("[*] attach_mac_to_surbs");
    println!("[*] Public key {}", key_pair.public_key());

    reply_surbs
        .into_iter()
        .map(|surb: ReplySurb| {
            // === Serialize the SURB
            let serialized: Vec<u8> = surb.to_bytes();
            println!("[*] Serialized SURB ({} bytes)", serialized.len());

            // === Sign it
            let mac: nym_crypto::asymmetric::ed25519::Signature =
                key_pair.private_key().sign(&serialized);
            println!("[*] Signature ({} bytes): ", mac.to_bytes().len());

            // === Verify with public key

            // === Wrap into SurbWithMac
            let with_mac = SurbWithMac { surb, mac };

            // === Re-serialize the wrapper and verify it still contains the same SURB
            let wrapper_bytes = with_mac.to_bytes();
            let surb_len = u16::from_be_bytes([wrapper_bytes[0], wrapper_bytes[1]]) as usize;
            let extracted = &wrapper_bytes[2..2 + surb_len];

           

            with_mac
        })
        .collect()
}

//i SHOULD CHECK THE SERILIZATION IF IS CORRECT WITH THE VERIFICATION STEP
pub fn AnonymousServiceImplementation_put(
    tag: nym_crypto::asymmetric::ed25519::PublicKey,
    surbs: Vec<SurbWithMac>,
) {
    let mut valid_surbs = Vec::new();

    for surb in surbs {
        let surb_bytes = surb.surb.to_bytes(); // Assuming `surb.surb` has `to_bytes()`
        if tag.verify(&surb_bytes, &surb.mac).is_ok() {
            valid_surbs.push(surb);
        } else {
        if cfg!(feature = "debug_requesting_authority_service")
            {
                println!("AnonymousServiceImplementation_put: Invalid signature for SURB, skipping...");
            }
        }
    }

    if valid_surbs.is_empty() {
        if cfg!(feature = "debug_requesting_authority_service")
        {
            println!("AnonymousServiceImplementation_put: No valid SURBs to insert for tag: {}", tag);
        }
        return;
    }

    let tag_bytes = tag.to_bytes();
    let mut map = ANONYMOUS_SURB_MAP.lock().unwrap();

    let entry = map.entry(tag_bytes);
    if let Entry::Occupied(mut e) = entry {
        e.get_mut().extend(valid_surbs);
    } else {
        map.insert(tag_bytes, valid_surbs);
    }


    println!("Valid SURBs inserted for tag: {}", tag);
}

/* 
pub fn AnonymousServiceImplementation_take(tag: &nym_crypto::asymmetric::ed25519::PublicKey) -> Option<Vec<SurbWithMac>> {
    let key = bs58::encode(tag).into_string();
    println!("[TAKE] Attempting to take surbs for tag (base58): {}", key);
    
    let mut map = ANONYMOUS_SURB_MAP.lock().unwrap();
    let result = map.remove(&key);

    match &result {
        Some(v) => println!("[TAKE] Found and removed {} surbs for tag.", v.len()),
        None => println!("[TAKE] No entry found for tag."),
    }

    result
}
*/
pub fn AnonymousServiceImplementation_count(tag: &nym_crypto::asymmetric::ed25519::PublicKey) -> usize {
    let tag_bytes = tag.to_bytes();
    println!("[COUNT] Counting surbs for tag (base58): {}", tag);

    let map = ANONYMOUS_SURB_MAP.lock().unwrap();
    let count = map.get(&tag_bytes).map(|v| v.len()).unwrap_or(0);
    println!("[COUNT] Found count: {}", count);

    count
}
pub fn AnonymousServiceImplementation_extract(
    pk: nym_crypto::asymmetric::ed25519::PublicKey,
    count: usize,
) -> (u16, Vec<u8>, Option<Vec<SurbWithMac>>) {
    let pk_bytes = pk.to_bytes();
    if cfg!(feature = "debug_requesting_authority_service"){
    println!("[EXTRACT]AnonymousServiceImplementation_extract Trying to extract {} surbs for tag (base58): {}", count, pk);
    }

    let mut map = ANONYMOUS_SURB_MAP.lock().unwrap();

    match map.get_mut(&pk_bytes) {
        Some(entry) => {
            if cfg!(feature = "debug_requesting_authority_service")
            {
                println!("[EXTRACT]AnonymousServiceImplementation_extract Found entry with {} surbs", entry.len());
            }

            if entry.len() < count {
                if cfg!(feature = "debug_requesting_authority_service"){
                println!(
                    "[EXTRACT]AnonymousServiceImplementation_extract Not enough surbs to extract. Needed {}, found {}",
                    count,
                    entry.len()
                );
            }
                let msg = format!(
                    "400: Not enough SURBs. Requested {}, available {}.",
                    count, entry.len()
                );
                return (400, msg.into_bytes(), None);
            }

            let extracted = entry.drain(..count).collect::<Vec<SurbWithMac>>();
                                    if cfg!(feature = "debug_requesting_authority_service"){
            println!("[EXTRACT]AnonymousServiceImplementation_extract Extracted {} surbs", extracted.len());
                                    }

            if entry.is_empty() {
                if cfg!(feature = "debug_requesting_authority_service")
                {
                    println!("[EXTRACT]AnonymousServiceImplementation_extract Entry now empty, removing from map.");
                }
                map.remove(&pk_bytes);
            }

            let msg = format!("200: Successfully extracted {} SURBs for {} ", extracted.len(),pk);
            (200, msg.into_bytes(), Some(extracted))
        }
        None => {
            if cfg!(feature = "debug_requesting_authority_service"){
            println!("[EXTRACT]AnonymousServiceImplementation_extract No entry found for tag.");
            }
            let msg = "404: No SURBs found for this public key.".to_string();
            (404, msg.into_bytes(), None)
        }
    }
}


// Serialize + Deserialize is not really used anymore (it was for a CBOR experiment)
// however, if we decided we needed it again, it's already here
impl Serialize for ReplySurb {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

impl<'de> Deserialize<'de> for ReplySurb {
    fn deserialize<D>(deserializer: D) -> Result<Self, <D as Deserializer<'de>>::Error>
    where
        D: Deserializer<'de>,
    {
        struct ReplySurbVisitor;

        impl Visitor<'_> for ReplySurbVisitor {
            type Value = ReplySurb;

            fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
                write!(formatter, "A replySURB must contain a valid symmetric encryption key and a correctly formed sphinx header")
            }

            fn visit_bytes<E>(self, bytes: &[u8]) -> Result<Self::Value, E>
            where
                E: SerdeError,
            {
                ReplySurb::from_bytes(bytes)
                    .map_err(|_| SerdeError::invalid_length(bytes.len(), &self))
            }
        }

        deserializer.deserialize_bytes(ReplySurbVisitor)
    }
}

impl ReplySurb {
    /// base overhead of a reply surb that exists regardless of type or number of key materials.
    pub(crate) const BASE_OVERHEAD: usize =
        SurbEncryptionKeySize::USIZE + HEADER_SIZE + NODE_ADDRESS_LENGTH;

    pub fn max_msg_len(packet_size: PacketSize) -> usize {
        // For detailed explanation (of ack overhead) refer to common\nymsphinx\src\preparer.rs::available_plaintext_per_packet()
        let ack_overhead = MAX_NODE_ADDRESS_UNPADDED_LEN + PacketSize::AckPacket.size();
        packet_size.plaintext_size() - ack_overhead - ReplySurbKeyDigestAlgorithm::output_size() - 1
    }

    // TODO: should this return `ReplySURBError` for consistency sake
    // or keep `NymTopologyError` because it's the only error it can actually return?
    pub fn construct<R>(
        rng: &mut R,
        recipient: &Recipient,
        average_delay: Duration,
        use_legacy_surb_format: bool,
        topology: &NymRouteProvider,
        _disable_mix_hops: bool, // TODO: support SURBs with no mix hops after changes to surb format / construction
    ) -> Result<Self, NymTopologyError>
    where
        R: RngCore + CryptoRng,
    {
        let route = topology.random_route_to_egress(rng, recipient.gateway())?;
        let delays = nym_sphinx_routing::generate_hop_delays(average_delay, route.len());
        let destination = recipient.as_sphinx_destination();

        let mut surb_material = SURBMaterial::new(route, delays, destination);
        if use_legacy_surb_format {
            surb_material = surb_material.with_version(X25519_WITH_EXPLICIT_PAYLOAD_KEYS_VERSION)
        }

        // this can't fail as we know we have a valid route to gateway and have correct number of delays
        Ok(ReplySurb {
            surb: surb_material.construct_SURB().unwrap(),
            encryption_key: SurbEncryptionKey::new(rng),
        })
    }

    pub fn encryption_key(&self) -> &SurbEncryptionKey {
        &self.encryption_key
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        // KEY || SURB_BYTES
        self.encryption_key
            .to_bytes()
            .into_iter()
            .chain(self.surb.to_bytes())
            .collect()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ReplySurbError> {
        if bytes.len() <= SurbEncryptionKeySize::USIZE {
            println!("ReplySurbError::TooShort");
            return Err(ReplySurbError::TooShort);
        }

        let encryption_key =
            SurbEncryptionKey::try_from_bytes(&bytes[..SurbEncryptionKeySize::USIZE])?;

        let surb = match SURB::from_bytes(&bytes[SurbEncryptionKeySize::USIZE..]) {
    Err(err) => {
        println!("SURB deserialization failed:"); // print the actual error
        return Err(ReplySurbError::RecoveryError(err));
    }
            Ok(surb) => {
                // we can't really check fully validity of the header, but at the very least we could make a sanity check
                // to make sure the first hop address is a valid socket address
                let _ = NymNodeRoutingAddress::try_from(surb.first_hop())?;
                surb
            }
        };

        Ok(ReplySurb {
            surb,
            encryption_key,
        })
    }

    pub fn to_base58_string(&self) -> String {
        bs58::encode(&self.to_bytes()).into_string()
    }

    pub fn from_base58_string<S: Into<String>>(val: S) -> Result<Self, ReplySurbError> {
        let bytes = match bs58::decode(val.into()).into_vec() {
            Ok(decoded) => decoded,
            Err(err) => return Err(ReplySurbError::MalformedStringError(err)),
        };
        Self::from_bytes(&bytes)
    }

    // Allows to optionally increase the packet size to send slightly longer reply.
    // the "used" surb produces the following bytes:
    // note that the `message` argument is expected to already contain all the required parts, i.e.:
    // - surb-ack
    // - key digest
    // - encrypted plaintext with padding to constant length
    pub fn apply_surb<M: AsRef<[u8]>>(
        self,
        message: M,
        packet_size: PacketSize,
        _packet_type: PacketType,
    ) -> Result<(NymPacket, NymNodeRoutingAddress), ReplySurbError> {
        let message_bytes = message.as_ref();
        if message_bytes.len() != packet_size.plaintext_size() {
            return Err(ReplySurbError::UnpaddedMessageError);
        }

        // this can realistically only fail on too long messages and we just checked for that
        let (packet, first_hop) = self
            .surb
            .use_surb(message_bytes, packet_size.payload_size())
            .expect("this error indicates inconsistent message length checking - it shouldn't have happened!");

        let first_hop_address = NymNodeRoutingAddress::try_from(first_hop).unwrap();

        Ok((NymPacket::Sphinx(packet), first_hop_address))
    }
        pub fn dummy() -> Self {
        use nym_crypto::asymmetric::identity;
        use rand::rngs::OsRng;

        // Create a dummy encryption key with randomness
        let encryption_key = SurbEncryptionKey::new(&mut OsRng);

        // Create a dummy SURB – requires that SURB supports dummy or mock creation
        let dummy_surb = SURB::from_bytes(&vec![0u8; ReplySurb::BASE_OVERHEAD])
            .unwrap_or_else(|_| panic!("SURB dummy construction failed"));

        ReplySurb {
            surb: dummy_surb,
            encryption_key,
        }
    }

}
