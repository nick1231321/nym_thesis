// Copyright 2022 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: Apache-2.0

use crate::client::real_messages_control::acknowledgement_control::PendingAcknowledgement;
use crate::client::real_messages_control::real_traffic_stream::{
    BatchRealMessageSender, RealMessage,
};
use std::sync::Mutex;
use std::sync::MutexGuard;
use sharks::{Sharks, Share};
use std::convert::TryFrom;


use num_bigint_dig::ExtendedGcd;
use once_cell::sync::Lazy;
use serde::{Serialize, Deserialize};
use rand::seq::SliceRandom;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use std::io::{self, Write};
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey};
use rand::thread_rng;
use rsa::traits::PublicKeyParts;
use crate::client::real_messages_control::{AckActionSender, Action};
use crate::client::replies::reply_controller::MaxRetransmissions;
use crate::client::replies::reply_storage::{ReceivedReplySurbsMap, SentReplyKeys, UsedSenderTags};
use crate::client::topology_control::{TopologyAccessor, TopologyReadPermit};
use nym_crypto::asymmetric::ed25519::{PublicKey,PUBLIC_KEY_LENGTH};
use nym_sphinx::acknowledgements::AckKey;
use nym_sphinx::addressing::clients::Recipient;
use crate::client::replies::reply_controller::ReplyController;
use nym_sphinx::anonymous_replies::requests::{AnonymousSenderTag, RepliableMessage, ReplyMessage,RepliableMessageContent};
use nym_sphinx::anonymous_replies::{ReplySurb, SurbEncryptionKey,attach_mac_to_surbs,AnonymousServiceImplementation_count,AnonymousServiceImplementation_extract,AnonymousServiceImplementation_put,SurbWithMac};//Maybe i will import the whole lib
use nym_sphinx::chunking::fragment::{Fragment, FragmentIdentifier};
use nym_sphinx::message::NymMessage;
use nym_sphinx::params::{PacketSize, PacketType};
use nym_sphinx::preparer::{MessagePreparer, PreparedFragment};
use nym_sphinx::Delay;
use nym_task::connections::TransmissionLane;
use nym_task::TaskClient;
use nym_topology::{NymRouteProvider, NymTopologyError};
use rand::{CryptoRng, Rng};
use std::fmt; // ← required for Display implementation
use arrayref::array_ref;
use hex;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use shamir::SecretData;
use reqwest::Client;
use base64::Engine;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tracing::{debug, error, info, trace, warn};
use lazy_static::lazy_static;
use rand::rngs::OsRng;
use num_bigint::{BigUint, RandBigInt};
use rand::RngCore;
type AesCtr = Ctr128BE<Aes256>;
const AES_IV_SIZE: usize = 16;
use aes::Aes256;
use ctr::Ctr128BE;
use cipher::{KeyIvInit, StreamCipher};
use sha2::{Sha256, Digest};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519PrivateKey, EphemeralSecret};
use std::fs;

pub fn read_public_key() -> Option<nym_crypto::asymmetric::ed25519::PublicKey> {
    print!("Enter public key of anonymous service(base58): ");
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();
    let input = input.trim();
    match bs58::decode(input).into_vec() {
        Ok(bytes) => match nym_crypto::asymmetric::ed25519::PublicKey::from_bytes(&bytes) {
            Ok(pk) => {
                println!("[✅] Successfully parsed public key: {:?}", pk);
                Some(pk)
            }
            Err(e) => {
                println!("[❌] Failed to convert bytes into PublicKey: {:?}", e);
                None
            }
        },
        Err(e) => {
            println!("[❌] Invalid base58: {:?}", e);
            None
        }
    }
}
pub async fn fetch_blind_signatures_bundle(
    server_url: &str,
    username: &str,
    password: &str,
    secret_count: usize,
) -> Result<BlindSignaturesBundle, Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();

    // Φορτώνουμε ΜΟΝΟ το main RSA public key (το κοινό κλειδί)
    let rsa_public_key = load_public_key_from_pem("../keys/key_pub.pem")?;

    // === MAIN SIGNATURE (rank 0) ===
    let (blinded_main_msg, r_main, main_random_id) =
        create_blind_message_with_factor(0, &rsa_public_key);

    let response_text = client
        .post(server_url)
        .json(&serde_json::json!({
            "username": username,
            "password": password,
            "blinded_message": base64::engine::general_purpose::STANDARD.encode(blinded_main_msg.to_bytes_be()),
            "key_id": "main"
        }))
        .send()
        .await?
        .text()
        .await?;

    let response: serde_json::Value = serde_json::from_str(&response_text)?;
    let main_sig_b64 = response["blind_signature"].as_str().ok_or("Missing blind_signature")?;
    let main_blinded_sig = num_bigint_dig::BigUint::from_bytes_be(
        &base64::engine::general_purpose::STANDARD.decode(main_sig_b64)?,
    );
    let main_signature = unblind_signature(&main_blinded_sig, &r_main, &rsa_public_key);

    // === SHAMIR-LIKE SIGNATURES (rank 1..N) ===
    let mut secret_signatures = Vec::new();

    for idx in 0..(secret_count+1) {//The last signature is used by the endpoint
        let rank = (idx as u32) + 1;
        let (blinded_msg, r, random_id) = create_blind_message_with_factor(rank, &rsa_public_key);

        let response_text = client
            .post(server_url)
            .json(&serde_json::json!({
                "username": username,
                "password": password,
                "blinded_message": base64::engine::general_purpose::STANDARD.encode(blinded_msg.to_bytes_be()),
                "key_id": format!("shamir{}", rank)
            }))
            .send()
            .await?
            .text()
            .await?;

        let response: serde_json::Value = serde_json::from_str(&response_text)?;
        let sig_b64 = response["blind_signature"].as_str().ok_or("Missing blind_signature")?;
        let blinded_sig = num_bigint_dig::BigUint::from_bytes_be(
            &base64::engine::general_purpose::STANDARD.decode(sig_b64)?,
        );
        let unblinded_sig = unblind_signature(&blinded_sig, &r, &rsa_public_key);

        secret_signatures.push(BlindSignatureForSecret {
            secret_index: (idx+1) as u8,
            signature: unblinded_sig,
            random_id,
        });
    }

    Ok(BlindSignaturesBundle {
        main_signature,
    main_rsa_public_key: rsa_public_key, // 
        secret_signatures,
        main_random_id,
    })
}








//This is used by the client
/// Dynamic storage for an OscarWildeAnonymousService:
/// Stores the descriptor, accumulated encrypted SURBs, and dynamic Shamir shares.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicOscarWildeStorage {
    /// The descriptor that defines total shamir shares and keys
    pub descriptor: OscarWildeAnonymousServiceDescriptor,

    /// Vector of encrypted SURBs (can grow dynamically)
    pub encrypted_surbs: Vec<EncryptedSurbsWithSignature>,

    /// Vector of Shamir secret shares (indexed by rank)
    pub shamir_shares: Vec<ShamirSecretShare>,
}
/// Inserts a Shamir secret share into dynamic storage, using the public key embedded in the share itself.
/// If all required shares are collected, reconstructs AES key and decrypts SURBs.
///
/// # Arguments
/// * `new_shamir_share` - The Shamir secret share to insert (contains Ed25519 public key).
///
/// # Returns
/// * `Some(Vec<ReplySurb>)` if all shares are collected and decryption succeeds.
/// * `None` if more shares are still required or no descriptor exists for this key.
/// Insert νέο Shamir share και κάνει reconstruct αν συμπληρωθεί
pub fn insert_shamir_share(new_shamir_share: ShamirSecretShare) -> Option<Vec<ReplySurb>> {
    let key_bytes = new_shamir_share.public_key.to_bytes().to_vec();

    let mut storage = DYNAMIC_OSCAR_WILDE_STORAGE
        .lock()
        .expect("Failed to lock DYNAMIC_OSCAR_WILDE_STORAGE");

    let entry = match storage.get_mut(&key_bytes) {
        Some(e) => e,
        None => {
            println!(
                "[WARN] No dynamic storage found for Ed25519 key {:?}. Cannot insert share.",
                key_bytes
            );
            return None;
        }
    };

    // Μην βάλεις duplicate share
    let exists = entry.shamir_shares.iter().any(|s| s.rank == new_shamir_share.rank);
    if exists {
        println!(
            "[WARN] Duplicate Shamir share rank {} rejected for key {:?}",
            new_shamir_share.rank, key_bytes
        );
    } else {
        entry.shamir_shares.push(new_shamir_share.clone());
        println!(
            "[DEBUG] Added Shamir share rank {} for key {:?}",
            new_shamir_share.rank, key_bytes
        );
    }

    // Αν έχουμε όλα τα shares που απαιτούνται, κάνε reconstruct
    if entry.shamir_shares.len() as u32 == entry.descriptor.shamir_shares {
        println!(
            "[INFO] All {} Shamir shares collected for key {:?}. Starting decryption...",
            entry.descriptor.shamir_shares, key_bytes
        );

        // Πάρε τα shares σε Vec<Vec<u8>> (raw)
        let share_bytes: Vec<Vec<u8>> = entry.shamir_shares.iter().map(|s| s.secret.clone()).collect();

        // Ανακατασκεύασε το AES key
        let aes_key = reconstruct_key_from_shares(&share_bytes, SHAMIR_THRESHOLD);

        // Δημιούργησε cipher
        let cipher = Aes256Gcm::new_from_slice(&aes_key).expect("Invalid AES key");
        let nonce_bytes = [0u8; 12];
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut decrypted_surbs = Vec::new();

        // Κάνε decrypt όλα τα encrypted SURBs
        for batch in &entry.encrypted_surbs {
            for (i, (ciphertext, _sig)) in batch.surbs_with_signatures.iter().enumerate() {
                match cipher.decrypt(nonce, ciphertext.as_ref()) {
                    Ok(plaintext) => {
                        match ReplySurb::from_bytes(&plaintext) {
                            Ok(surb) => decrypted_surbs.push(surb),
                            Err(_) => println!("[ERROR] Failed to parse ReplySurb at index {}", i),
                        }
                    }
                    Err(_) => println!("[ERROR] Failed to decrypt SURB at index {}", i),
                }
            }
        }

        return Some(decrypted_surbs);
    }

    None
}


const NUM_SURBS_TO_RETURN: usize = 50; // πόσα SURBs να δίνουμε κάθε φορά
//na to kano na stelni minima gia parapano
pub fn get_descriptor_with_surbs_if_valid(
    ed25519_pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
    provided_signature: &num_bigint_dig::BigUint,
    random_id: &[u8; 16],
) -> (
    Option<OscarWildeAnonymousServiceDescriptor>,
    Vec<(Vec<u8>, nym_crypto::asymmetric::ed25519::Signature)>,
    String,
    bool,
) {
    // Attempt to lock global storage
    let mut storage = match OSCAR_WILDE_STORAGE.lock() {
        Ok(s) => s,
        Err(_) => return (None, Vec::new(), "500 Internal Error".to_string(), false),
    };

    // Convert Ed25519 pubkey to bytes for lookup
    let key_bytes = ed25519_pubkey.to_bytes().to_vec();

    // Lookup descriptor and SURBs associated with this public key
    let stored_data = match storage.get_mut(&key_bytes) {
        Some(data) => data,
        None => return (None, Vec::new(), "404 Not Found".to_string(), false),
    };

    // Verify RSA signature
    let rsa_key_to_use = &stored_data.descriptor.rsa_verification_key;
    let rank = 0;

    match verify_unblinded_signature(provided_signature, rsa_key_to_use, rank, random_id) {
        Ok(_) => {
            println!("[INFO] ✅ RSA signature verified, preparing SURBs");

            // Drain SURBs from storage
            let surbs = stored_data
                .encrypted_surbs_with_signature
                .take_n_surbs(NUM_SURBS_TO_RETURN);

            // Check if we have enough SURBs
            if surbs.len() < NUM_SURBS_TO_RETURN as usize {
                // Not enough SURBs: return None + message
                return (
                    None,
                    Vec::new(),
                    "204 Not Enough SURBs".to_string(),
                    true,
                );
            }

            // We have enough SURBs: return descriptor + SURBs
            (
                Some(stored_data.descriptor.clone()),
                surbs,
                "200 OK".to_string(),
                false,
            )
        }
        Err(_) => {
            println!("[WARN] ❌ Main signature verification failed for {:?}", key_bytes);
            (None, Vec::new(), "401 Invalid Signature".to_string(), false)
        }
    }
}


/// Static global storage: Maps Ed25519 public key bytes to the dynamic data
pub static DYNAMIC_OSCAR_WILDE_STORAGE: Lazy<Mutex<HashMap<Vec<u8>, DynamicOscarWildeStorage>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/* 
/// Inserts a Shamir secret share into dynamic storage for a given Ed25519 public key.
/// If all required shares have been collected, reconstructs the AES key and decrypts SURBs.
///
/// # Arguments
/// * `ed25519_pubkey` - The Ed25519 public key identifying the anonymous service.
/// * `new_shamir_share` - The Shamir secret share to insert.
///
/// # Returns
/// * `Some(Vec<ReplySurb>)` if all shares are collected and decryption succeeds.
/// * `None` if more shares are still required or no descriptor exists for the given key.
pub fn insert_shamir_share_for_ed25519_key(
    new_shamir_share: ShamirSecretShare,
) -> Option<Vec<ReplySurb>> {
    // Convert the public key to bytes (used as HashMap key)
    let key_bytes = new_shamir_share.public_key.to_bytes().to_vec();

    // Lock the global storage
    let mut storage = DYNAMIC_OSCAR_WILDE_STORAGE
        .lock()
        .expect("Failed to lock DYNAMIC_OSCAR_WILDE_STORAGE");

    // Find the entry for this key
    let entry = match storage.get_mut(&key_bytes) {
        Some(e) => e,
        None => {
            println!(
                "[WARN] No dynamic storage found for Ed25519 key {:?}. Cannot insert share.",
                key_bytes
            );
            return None;
        }
    };

    // --- Insert the new share if not duplicate ---
    let exists = entry.shamir_shares.iter().any(|s| s.rank == new_shamir_share.rank);
    if exists {
        println!(
            "[WARN] Duplicate Shamir share rank {} rejected for key {:?}",
            new_shamir_share.rank, key_bytes
        );
    } else {
        entry.shamir_shares.push(new_shamir_share.clone());
        println!(
            "[DEBUG] Added Shamir share rank {} for key {:?}",
            new_shamir_share.rank, key_bytes
        );
    }

    // --- Check if we now have all required shares ---
    if entry.shamir_shares.len() as u32 == entry.descriptor.shamir_shares {
        println!(
            "[INFO] All {} Shamir shares collected for key {:?}. Starting decryption...",
            entry.descriptor.shamir_shares, key_bytes
        );

        // 1. Gather all secret fragments
        let share_bytes: Vec<Vec<u8>> = entry
            .shamir_shares
            .iter()
            .map(|s| s.secret.clone())
            .collect();

        // 2. Reconstruct AES key
        let aes_key = reconstruct_key_from_shares(&share_bytes, SHAMIR_THRESHOLD);

        // 3. Prepare AES cipher
        let cipher = Aes256Gcm::new_from_slice(&aes_key).expect("Invalid AES key");
        let nonce_bytes = [0u8; 12]; // Fixed nonce (improvement: random per batch)
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut decrypted_surbs = Vec::new();

        // 4. Iterate through encrypted SURBs and decrypt
        for batch in &entry.encrypted_surbs {
            for (i, (ciphertext, _sig)) in batch.surbs_with_signatures.iter().enumerate() {
                match cipher.decrypt(nonce, ciphertext.as_ref()) {
                    Ok(plaintext) => {
                        match ReplySurb::from_bytes(&plaintext) {
                            Ok(surb) => decrypted_surbs.push(surb),
                            Err(_) => {
                                println!("[ERROR] Failed to parse ReplySurb at index {}", i);
                            }
                        }
                    }
                    Err(_) => {
                        println!("[ERROR] Failed to decrypt SURB at index {}", i);
                    }
                }
            }
        }

        // Return decrypted SURBs
        return Some(decrypted_surbs);
    }

    // Not enough shares yet
    None
}
*/
/// Inserts or updates dynamic storage for Oscar Wilde Anonymous Service data.
/// 
/// This function:
/// 1. Uses the Ed25519 public key stored inside the descriptor (no separate parameter).
/// 2. Adds encrypted SURBs and Shamir secret shares to the dynamic storage.
/// 3. Once all Shamir shares are collected, reconstructs the AES key and decrypts SURBs.
///
/// # Arguments
/// * `descriptor` - Full service descriptor containing Ed25519 key, RSA key, and share count.
/// * `new_surbs` - Optional batch of encrypted SURBs with signatures to store.
/// * `new_shamir_share` - Optional single Shamir secret share to store.
///
/// # Returns
/// * `Some(Vec<ReplySurb>)` if all shares are collected and decryption succeeds.
/// * `None` if more shares are still required.
/// 
pub fn insert_oscar_wilde_data(
    descriptor: OscarWildeAnonymousServiceDescriptor,
    new_surbs: Option<EncryptedSurbsWithSignature>,
    new_shamir_share: Option<ShamirSecretShare>,
) -> Option<Vec<ReplySurb>> {
    // Convert the Ed25519 public key inside the descriptor to bytes (used as a hashmap key)
    let key_bytes = descriptor.ed25519_public_key.to_bytes().to_vec();

    // Lock the global dynamic storage mutex
    // NOTE: std::sync::Mutex is used here; if called inside async contexts, consider tokio::sync::Mutex
    let mut storage = DYNAMIC_OSCAR_WILDE_STORAGE
        .lock()
        .expect("Failed to lock DYNAMIC_OSCAR_WILDE_STORAGE");
    
    // Ensure an entry exists for this Ed25519 key.
    // If not present, create a new DynamicOscarWildeStorage initialized with empty vectors.
    let entry = storage.entry(key_bytes.clone()).or_insert_with(|| DynamicOscarWildeStorage {
        descriptor: descriptor.clone(),
        encrypted_surbs: Vec::new(),
        shamir_shares: Vec::new(),
    });

    // --- Handle new SURBs (if provided) ---
    if let Some(surbs) = new_surbs {
        // Verify SURB signatures using the descriptor's Ed25519 public key
        let (verified, message) = surbs.verify_surbs(&descriptor.ed25519_public_key);

        if verified {
            println!("[INFO] SURB signatures verified successfully: {}", message);
            // Append verified SURBs to storage
            entry.encrypted_surbs.push(surbs);
        } else {
            println!("[WARN] SURB signature verification failed: {}", message);
        }
    }

    // --- Handle new Shamir secret share (if provided) ---
    if let Some(share) = new_shamir_share {
        // Check for duplicate shares by rank
        let exists = entry.shamir_shares.iter().any(|s| s.rank == share.rank);
        if exists {
            println!(
                "[WARN] Duplicate Shamir share with rank {} rejected for key {:?}",
                share.rank, key_bytes
            );
        } else {
            // Add new share to storage
            entry.shamir_shares.push(share.clone());
            println!(
                "[DEBUG] Added Shamir share rank {} for key {:?}",
                share.rank, key_bytes
            );
        }
    }
/* 
    // --- Check if we have collected all required shares ---
    if entry.shamir_shares.len() as u32 == entry.descriptor.shamir_shares {
        println!(
            "[INFO] All {} Shamir shares collected for key {:?}. Starting decryption...",
            entry.descriptor.shamir_shares, key_bytes
        );

        // 1. Collect raw share bytes
        let share_bytes: Vec<Vec<u8>> = entry.shamir_shares.iter().map(|s| s.secret.clone()).collect();

        // 2. Reconstruct the AES key using Shamir's Secret Sharing
        let aes_key = reconstruct_key_from_shares(&share_bytes, SHAMIR_THRESHOLD);

        // 3. Initialize AES-GCM cipher
        let cipher = Aes256Gcm::new_from_slice(&aes_key).expect("Invalid AES key");
        let nonce_bytes = [0u8; 12]; // fixed nonce (may want to randomize later)
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut decrypted_surbs = Vec::new();

        // 4. Iterate through all stored encrypted SURBs and attempt decryption
        for batch in &entry.encrypted_surbs {
            for (i, (ciphertext, _sig)) in batch.surbs_with_signatures.iter().enumerate() {
                // Attempt decryption
                match cipher.decrypt(nonce, ciphertext.as_ref()) {
                    Ok(plaintext) => {
                        // Parse plaintext into ReplySurb structure
                        match ReplySurb::from_bytes(&plaintext) {
                            Ok(surb) => decrypted_surbs.push(surb),
                            Err(_) => {
                                println!("[ERROR] Failed to parse ReplySurb at index {}", i);
                            }
                        }
                    }
                    Err(_) => {
                        println!("[ERROR] Failed to decrypt SURB at index {}", i);
                    }
                }
            }
        }

        // Return decrypted SURBs (caller will likely handle them)
        return Some(decrypted_surbs);
    }*/

    // Not enough shares yet — return None
    None
}
/// Returns a copy of the share with the given secret number (if it exists)
pub fn get_secret_by_key_and_number(
    ed25519_pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
    secret_number: u32, // change to u32/u64 if that's your field type
) -> Option<ShamirSecretShare> {
    let key_bytes = ed25519_pubkey.to_bytes().to_vec();

    let storage = DYNAMIC_OSCAR_WILDE_STORAGE
        .lock()
        .ok()?; // if the mutex is poisoned, return None

    let entry = storage.get(&key_bytes)?;

    // assuming your ShamirSecretShare has a field like `secret_number: u128`
    entry
        .shamir_shares
        .iter()
        .find(|s| s.rank == secret_number)
        .cloned()
}

/// Retrieves a cloned descriptor for the given Ed25519 public key from the dynamic storage.
///
/// # Arguments
/// * `pubkey` - The Ed25519 public key to search for.
///
/// # Returns
/// * `Some(OscarWildeAnonymousServiceDescriptor)` if found, otherwise `None`.
pub fn get_oscar_wildedescriptor_with_ed25519_key(
    pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
) -> Option<OscarWildeAnonymousServiceDescriptor> {
    // Convert the public key to bytes
    let key_bytes = pubkey.to_bytes().to_vec();

    // Lock the global storage
    let storage = DYNAMIC_OSCAR_WILDE_STORAGE
        .lock()
        .expect("Failed to lock DYNAMIC_OSCAR_WILDE_STORAGE");

    // Perform lookup and clone descriptor if exists
    storage.get(&key_bytes).map(|entry| entry.descriptor.clone())
}



//Τhis is used by the authority
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOscarWildeData {
    /// Descriptor for the anonymous service (Shamir shares, RSA, Ed25519)
    pub descriptor: OscarWildeAnonymousServiceDescriptor,

    /// Encrypted SURBs + signatures to be returned
    pub encrypted_surbs_with_signature: EncryptedSurbsWithSignature,

    /// Shamir secret share associated with this descriptor
    pub shamir_secret_share: ShamirSecretShare,
}
/// Attempts to verify an RSA signature for a stored Shamir secret share
/// belonging to an OscarWilde anonymous service.
///
/// # Purpose
/// This function checks if the provided RSA signature is valid for the secret
/// share associated with a given Ed25519 public key. If the signature is valid,
/// the secret share is returned. If the signature is invalid, a message is
/// returned informing the caller that a secret with a certain `rank` is stored,
/// but not revealed (to avoid leaking sensitive information).
///
/// # Arguments
/// * `ed25519_pubkey` - The Ed25519 public key identifying the anonymous service
/// * `provided_signature` - The RSA unblinded signature that needs to be verified
/// * `random_id` - The random ID (nonce) used during the blinding process
///
/// # Returns
/// * `(Some(ShamirSecretShare), "200 OK")` if the signature is valid and the secret share is returned
/// * `(None, "404 Not Found")` if there is no secret share stored for this public key
/// * `(None, "401 Invalid Signature: Secret with rank X exists but cannot be retrieved")`
///    if a secret exists for this key but the provided signature is invalid
/// * `(None, "500 Internal Error")` if a locking error occurs (poisoned mutex)
///
/// # Security
/// - On invalid signature, the existence of the secret share (its rank) is acknowledged
///   but the actual secret share data is never returned.
/// - This approach prevents information leaks while still giving useful error messages
///   for debugging or client-side logic.
pub fn get_shamir_secret_if_signature_valid(
    ed25519_pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
    provided_signature: &num_bigint_dig::BigUint,
    random_id: &[u8; 16],
) -> (Option<ShamirSecretShare>, String) {
    // Attempt to lock the global storage (mutex).
    // If this fails, something is very wrong (poisoned mutex).
    let storage = match OSCAR_WILDE_STORAGE.lock() {
        Ok(s) => s,
        Err(_) => return (None, "500 Internal Error".to_string()),
    };

    // Convert the Ed25519 key to raw bytes for hashmap lookup.
    let key_bytes = ed25519_pubkey.to_bytes().to_vec();

    // Look up the stored data for this specific public key.
    let stored_data = match storage.get(&key_bytes) {
        Some(data) => data,
        None => return (None, "404 Not Found".to_string()), // No secret share stored
    };

    // Extract the RSA public key used for verification and the rank of the share.
    let rsa_key_to_use = &stored_data.descriptor.rsa_verification_key;
    let rank = stored_data.shamir_secret_share.rank;

    // Perform RSA signature verification.
    match verify_unblinded_signature(provided_signature, rsa_key_to_use, rank, random_id) {
        // If verification is successful, return the secret share with 200 OK.
        Ok(_) => {
            println!("[INFO] ✅ RSA signature verification successful");
            (Some(stored_data.shamir_secret_share.clone()), "200 OK".to_string())
        }
        // If verification fails, do not reveal the secret but inform the caller
        // that a secret with this rank exists (for debugging/client logic).
        Err(_) => {
            let msg = format!(
                "401 Invalid Signature: Secret with rank {} exists but cannot be retrieved",
                rank
            );
            println!(
                "[WARN] ❌ RSA signature verification failed for key {:?}, {}",
                key_bytes, msg
            );
            (None, msg)
        }
    }
}


/// Helper: Verify RSA unblinded signature against expected SHA-256 hash
pub fn verify_unblinded_signature(
    sig: &num_bigint_dig::BigUint,
    rsa_public_key: &RsaPublicKey,
    rank: u32,
    random_id: &[u8; 16],
) -> Result<(), Box<dyn std::error::Error>> {
    // Construct raw = MAGIC_PREFIX || random_id || rank
    let mut raw = Vec::new();
    raw.extend_from_slice(MAGIC_PREFIX);
    raw.extend_from_slice(random_id);
    raw.extend_from_slice(&rank.to_be_bytes());

    // Hash raw message
    let expected_hash = Sha256::digest(&raw);

    // Decrypt RSA signature
    let decrypted = sig.modpow(rsa_public_key.e(), rsa_public_key.n());
    let decrypted_bytes = decrypted.to_bytes_be();

    // Compare decrypted value to expected hash
    if decrypted_bytes == expected_hash.as_slice() {
        Ok(())
    } else {
        Err("Verification failed".into())
    }
}


/// Static global storage:
/// Maps Ed25519 public key bytes -> Stored data
pub static OSCAR_WILDE_STORAGE: Lazy<Mutex<HashMap<Vec<u8>, StoredOscarWildeData>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
/// Checks if an OscarWilde anonymous service exists for the given Ed25519 public key
pub fn does_oscar_wilde_service_exist(
    ed25519_pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
) -> bool {
    let key_bytes = ed25519_pubkey.to_bytes().to_vec();
    let storage = OSCAR_WILDE_STORAGE
        .lock()
        .expect("Failed to lock OSCAR_WILDE_STORAGE");
    storage.contains_key(&key_bytes)
}

pub fn store_oscar_wilde_data(
    descriptor: OscarWildeAnonymousServiceDescriptor,
    encrypted_surbs_with_signature: EncryptedSurbsWithSignature,
    shamir_secret_share: ShamirSecretShare,
) {
    let key_bytes = descriptor.ed25519_public_key.to_bytes().to_vec();

    let mut storage = OSCAR_WILDE_STORAGE.lock().expect("Failed to lock OSCAR_WILDE_STORAGE");
    println!("[DEBUG] Stored OscarWilde data for key {:?}", key_bytes);

    storage.insert(
        key_bytes,
        StoredOscarWildeData {
            descriptor,
            encrypted_surbs_with_signature,
            shamir_secret_share,
        },
    );
}
/// Appends a new batch of encrypted SURBs with signatures to the stored data in `OSCAR_WILDE_STORAGE`
/// after verifying their signatures.
///
/// # Arguments
/// * `public_key` - The Ed25519 public key identifying the stored service.
/// * `new_surbs` - The new batch of `EncryptedSurbsWithSignature` to verify and append.
///
/// # Returns
/// - `(true, "200 SURBs appended successfully")` if verification succeeds and SURBs are appended.
/// - `(false, "404 Service not found")` if the service does not exist in storage.
/// - `(false, "500 SURB signature verification failed at index X")` if verification fails.
pub fn verify_and_append_surbs_to_storage(
    public_key: &nym_crypto::asymmetric::ed25519::PublicKey,
    new_surbs: EncryptedSurbsWithSignature,
) -> (bool, String) {
    // Convert Ed25519 public key to bytes for hashmap lookup
    let key_bytes = public_key.to_bytes().to_vec();

    // Lock storage
    let mut storage = match OSCAR_WILDE_STORAGE.lock() {
        Ok(s) => s,
        Err(_) => return (false, "500 Failed to lock OSCAR_WILDE_STORAGE".to_string()),
    };

    // Check if service exists
    let stored_data = match storage.get_mut(&key_bytes) {
        Some(data) => data,
        None => return (false, "404 Service not found".to_string()),
    };

    // Verify signatures of new SURBs
    let (valid, message) = new_surbs.verify_surbs(public_key);
    if !valid {
        // Verification failed
        return (false, message);
    }

    // Append verified SURBs to existing storage
    stored_data
        .encrypted_surbs_with_signature
        .append_surbs(new_surbs);

    (true, "200 SURBs appended successfully".to_string())
}

pub const MAGIC_PREFIX: &[u8] = b"NYM_OSCAR_WILDE";

/// Verifies an unblinded RSA signature against either the main descriptor's RSA key
/// or a Shamir secret share's RSA key, depending on the provided rank.
///
/// # Parameters
/// - `ed25519_pubkey`: The Ed25519 public key that identifies the stored Oscar Wilde data.
/// - `provided_signature`: The RSA unblinded signature to verify.
/// - `rank`: The index of the share to verify against.  
///   - `0` → Uses the descriptor's main RSA public key.  
///   - `>0` → Uses the RSA key associated with the Shamir secret share.
///
/// # Returns
/// - `(true, "200 ...")` if the signature is valid.
/// - `(false, "404 ...")` if no descriptor is stored for the provided key.
/// - `(false, "500 ...")` if the signature verification fails.
///
/// # Notes
/// - The signed message is reconstructed internally using a fixed `MAGIC_PREFIX`
///   and the `rank` encoded in big-endian format.
/// - This design ensures consistency in verification without requiring the original random bytes.
///
/// # Example
/// ```rust
/// let (ok, msg) = verify_unblinded_signature_for_share(&ed25519_key, &signature, 1);
/// println!("Verification result: {} - {}", ok, msg);
/// ```
pub fn verify_unblinded_signature_for_share(
    ed25519_pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
    provided_signature: &num_bigint_dig::BigUint,
    rank: u32,
) -> (bool, String) {
    // 1. Retrieve stored data for this Ed25519 public key
    let storage = OSCAR_WILDE_STORAGE.lock().unwrap();
    let key_bytes = ed25519_pubkey.to_bytes().to_vec();
    let stored_data = match storage.get(&key_bytes) {
        Some(data) => data,
        None => {
            return (
                false,
                "404 No stored descriptor found for provided Ed25519 key".to_string(),
            );
        }
    };

    // 2. Decide which RSA key to use:
    //    - rank 0 => descriptor's RSA key
    //    - rank >0 => RSA key embedded in the Shamir secret share
    let rsa_key_to_use = &stored_data.descriptor.rsa_verification_key;
 

    // 3. Rebuild the message to be verified: MAGIC_PREFIX + rank bytes
    let mut buffer = Vec::new();
    buffer.extend_from_slice(MAGIC_PREFIX); // fixed prefix for integrity
    buffer.extend_from_slice(&rank.to_be_bytes());

    // Hash the message using SHA-256
    let hash = sha2::Sha256::digest(&buffer);

    // 4. Verify RSA signature using PKCS#1 v1.5 without OID prefix
    let verify_result = rsa_key_to_use.verify(
        rsa::Pkcs1v15Sign::new_unprefixed(),
        &hash,
        &provided_signature.to_bytes_be(),
    );

    // 5. Return result with HTTP-like code and message
    match verify_result {
        Ok(_) => (true, "200 Signature successfully verified".to_string()),
        Err(_) => (false, "500 Invalid signature for given rank".to_string()),
    }
}



/// Verifies all SURB signatures using the provided Ed25519 public key.
/// Returns (bool, String) where:
/// - bool = true if all signatures are valid, false otherwise
/// - String = "200 ..." or "500 ..." message for debugging/logging
pub fn verify_all_surb_signatures_with_message(
    pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
    encrypted_surbs: &EncryptedSurbsWithSignature,
) -> (bool, String) {
    let mut failed_indices = Vec::new();

    for (index, (surb_bytes, signature)) in encrypted_surbs.surbs_with_signatures.iter().enumerate() {
        if pubkey.verify(&surb_bytes, signature).is_err() {
            failed_indices.push(index);
        }
    }

    if failed_indices.is_empty() {
        (
            true,
            "200 All SURB signatures verified successfully.".to_string(),
        )
    } else {
        let indices_str: Vec<String> = failed_indices.iter().map(|i| i.to_string()).collect();
        (
            false,
            format!(
                "500 Verification failed for SURBs at positions: {}",
                indices_str.join(", ")
            ),
        )
    }
}



/// Retrieves a `BlindSignaturesBundle` for a given Ed25519 public key (if exists).
///
/// # Arguments
/// * `ed25519_pubkey` - The Ed25519 public key to look up.
///
/// # Returns
/// * `Some(&BlindSignaturesBundle)` if found
/// * `None` if no entry exists for this key
pub fn get_blind_signatures_bundle(
    ed25519_pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
) -> Option<BlindSignaturesBundle> {
    let map = BLIND_SIGNATURES_BUNDLES
        .lock()
        .expect("Failed to lock BLIND_SIGNATURES_BUNDLES");

    let key_bytes = ed25519_pubkey.to_bytes().to_vec();

    // Return a clone so caller can use it without borrow issues
    map.get(&key_bytes).cloned()
}

/// Stores BlindSignaturesBundle indexed by Ed25519 public key bytes
pub static BLIND_SIGNATURES_BUNDLES: Lazy<Mutex<HashMap<Vec<u8>, BlindSignaturesBundle>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
/// Inserts or updates the BlindSignaturesBundle for a specific Ed25519 public key.
///TODO: A function that reads signatures from files.
/// # Arguments
/// * `ed25519_pubkey` - The Ed25519 public key that identifies the client
/// * `bundle` - The BlindSignaturesBundle to store
pub fn insert_blind_signatures_bundle(
    ed25519_pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
    bundle: BlindSignaturesBundle,
) {
    let mut map = BLIND_SIGNATURES_BUNDLES
        .lock()
        .expect("Failed to lock BLIND_SIGNATURES_BUNDLES");

    let key_bytes = ed25519_pubkey.to_bytes().to_vec();
    map.insert(key_bytes, bundle);

    println!("[DEBUG] Stored BlindSignaturesBundle for key {:?}", ed25519_pubkey.to_bytes());
}

pub fn unblind_signature(
    blinded_signature: &num_bigint_dig::BigUint,
    r: &num_bigint_dig::BigUint,
    rsa_public_key: &rsa::RsaPublicKey,
) -> num_bigint_dig::BigUint {
    use num_bigint_dig::ModInverse;

    // Μετατροπή modulus
    let n = num_bigint_dig::BigUint::from_bytes_be(&rsa_public_key.n().to_bytes_be());

    // Modular inverse του r
    let r_inv = r.mod_inverse(&n).expect("No modular inverse").to_biguint().unwrap();

    // Υπολογισμός unblinded υπογραφής
    (blinded_signature * r_inv) % n
}
pub fn create_blind_message_with_factor(
    rank: u32,
    rsa_public_key: &rsa::RsaPublicKey,
) -> (num_bigint_dig::BigUint, num_bigint_dig::BigUint, [u8; 16]) {
    use sha2::{Sha256, Digest};
    use num_bigint_dig::RandBigInt;
    use num_integer::Integer;
    use num_traits::identities::One;
    use rand::thread_rng;
    use rand::RngCore;

    let mut random_id = [0u8; 16];
    thread_rng().fill_bytes(&mut random_id);

    let mut raw = Vec::new();
    raw.extend_from_slice(MAGIC_PREFIX);
    raw.extend_from_slice(&random_id);
    raw.extend_from_slice(&rank.to_be_bytes());

    let hash = Sha256::digest(&raw);
    let message = num_bigint_dig::BigUint::from_bytes_be(&hash);

    let n = num_bigint_dig::BigUint::from_bytes_be(&rsa_public_key.n().to_bytes_be());
    let e = num_bigint_dig::BigUint::from_bytes_be(&rsa_public_key.e().to_bytes_be());

    let r = loop {
        let candidate = num_bigint_dig::RandBigInt::gen_biguint_below(&mut thread_rng(), &n);
        if candidate.gcd(&n).is_one() {
            break candidate;
        }
    };

    let blinded_message = (&message * r.modpow(&e, &n)) % &n;

    (blinded_message, r, random_id)
}









/// A globally accessible, mutable static RSA public key. This will be used by the group to verify with whom is speaking
pub static STATIC_RSA_PUBKEY: Lazy<Mutex<Option<RsaPublicKey>>> = Lazy::new(|| Mutex::new(None));


/// Initialize the static RSA public key with the provided key. Used by the oscarwilde anonymous service to verify with whom is speaking
pub fn initialize_rsa_pubkey(new_key: RsaPublicKey) {
    let mut key_lock = STATIC_RSA_PUBKEY.lock().expect("Failed to lock STATIC_RSA_PUBKEY");
    *key_lock = Some(new_key);
}

/// Retrieve a clone of the RSA public key if initialized
pub fn get_rsa_pubkey() -> Option<RsaPublicKey> {
    let key_lock = STATIC_RSA_PUBKEY.lock().expect("Failed to lock STATIC_RSA_PUBKEY");
    key_lock.clone()
}

/// Encrypted SURBs with signatures. Stored to the authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSurbsWithSignature {
    pub surbs_with_signatures: Vec<(Vec<u8>, nym_crypto::asymmetric::ed25519::Signature)>,
}

impl EncryptedSurbsWithSignature {
    /// Append another batch of SURBs with signatures to the existing vector
    pub fn append_surbs(&mut self, new_surbs: EncryptedSurbsWithSignature) {
        self.surbs_with_signatures
            .extend(new_surbs.surbs_with_signatures);
    }

    /// Convenience: Append directly from a vector
    pub fn append_from_vec(
        &mut self,
        extra: Vec<(Vec<u8>, nym_crypto::asymmetric::ed25519::Signature)>,
    ) {
        self.surbs_with_signatures.extend(extra);
    }

    /// Retrieve and remove the first `count` SURBs.
    ///
    /// # Behavior
    /// - If the stored SURBs are fewer than `count`, returns an **empty vector** (nothing is removed).
    /// - Otherwise, removes and returns the first `count` SURBs.
    pub fn take_n_surbs(
        &mut self,
        count: usize,
    ) -> Vec<(Vec<u8>, nym_crypto::asymmetric::ed25519::Signature)> {
        // Check if we have enough SURBs
        if self.surbs_with_signatures.len() < count {
            // Not enough SURBs: return empty vector and do not modify storage
            return Vec::new();
        }

        // Otherwise, remove and return the requested number of SURBs
        self.surbs_with_signatures.drain(0..count).collect()
    }

        /// Verify all SURB signatures against a provided Ed25519 public key.
    ///
    /// # Parameters
    /// - `public_key`: The Ed25519 public key to verify the signatures against.
    ///
    /// # Returns
    /// - `(true, "200 All SURBs verified successfully")` if all signatures are valid.
    /// - `(false, "500 SURB at index X failed verification")` if any signature fails.
    pub fn verify_surbs(
        &self,
        public_key: &nym_crypto::asymmetric::ed25519::PublicKey,
    ) -> (bool, String) {
        for (index, (surb_data, signature)) in self.surbs_with_signatures.iter().enumerate() {
            // Attempt to verify each signature
            if let Err(_) = public_key.verify(surb_data, signature) {
                // Return failure message with index of failed SURB
                return (
                    false,
                    format!("500 SURB signature verification failed at index {}", index),
                );
            }
        }

        // If loop completes, all SURBs were valid
        (true, "200 All SURB signatures verified successfully".to_string())
    }

}


/// Generate AES key and encrypt data
pub fn encrypt_data(plaintext: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // 32-byte AES key
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);

    // 12-byte AES-GCM nonce
    let nonce_bytes = [0u8; 12];
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Encrypt
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let ciphertext = cipher.encrypt(nonce, plaintext).unwrap();

    (ciphertext, nonce_bytes.to_vec(), key.to_vec())
}

/// Split AES key into Shamir shares
/// Σπάει το AES key σε Shamir shares (επιστρέφει Vec<Vec<u8>>)
pub fn split_key_into_shares(
    key: &[u8],
    threshold: u8,
    total_shares: u8,
) -> Vec<Vec<u8>> {
    let sharks = Sharks(threshold);
    let shares: Vec<Share> = sharks.dealer(key).take(total_shares as usize).collect();

    // Κάθε share σε Vec<u8> με Vec::from(&Share)
    shares.into_iter().map(|s| Vec::from(&s)).collect()
}

/// Reconstruct AES key from Shamir shares
pub fn reconstruct_key_from_shares(shares: &[Vec<u8>], threshold: u8) -> Vec<u8> {
    let sharks = Sharks(threshold);

    // Μετατρέπουμε κάθε Vec<u8> σε Share με try_from
    let share_structs: Vec<Share> = shares
        .iter()
        .map(|bytes| Share::try_from(bytes.as_slice()).expect("Invalid share bytes"))
        .collect();

    // Recover secret
    sharks.recover(&share_structs).expect("Failed to recover secret")
}




/// Sign Shamir share with Ed25519
pub fn sign_shamir_share(
    share: Vec<u8>,
    rank: u32,
    keypair: &nym_crypto::asymmetric::ed25519::KeyPair,
) -> ShamirSecretShare {
    let signature = keypair.private_key().sign(&share);
    ShamirSecretShare {
        secret: share,
        public_key: keypair.public_key().clone(),
        signature,
        rank,
    }
}
//Used in group as when posting secrets.
pub static RSA_KEYS: Lazy<Mutex<Option<Vec<rsa::RsaPublicKey>>>> = Lazy::new(|| Mutex::new(None));
pub fn get_main_rsa_key() -> Option<RsaPublicKey> {
    let stored = RSA_KEYS.lock().unwrap();
    stored.as_ref().and_then(|keys| keys.get(0).cloned())
}
pub fn get_shamir_rsa_keys() -> Option<Vec<RsaPublicKey>> {
    let stored = RSA_KEYS.lock().unwrap();
    stored.as_ref().map(|keys| keys.iter().skip(1).cloned().collect())
}


/// Number of shares required to reconstruct (threshold)
pub const SHAMIR_THRESHOLD: u8 = 2;
/// Total number of shares created
pub const SHAMIR_TOTAL_SHARES: u8 = 2;
/// Global static storage for AES key.
/// 
/// - Initialized to `None` at program start.
/// - The first call to `encrypt_surbs_and_split_key` generates a new AES key and stores it here.
/// - Subsequent calls reuse the same AES key (persisting across the lifetime of the process).
/// 
/// This ensures consistent encryption/decryption across multiple calls without regenerating keys.
static AES_KEY_STORAGE: Lazy<Mutex<Option<[u8; 32]>>> = Lazy::new(|| Mutex::new(None));

/// Encrypts a batch of SURBs (Single-Use Reply Blocks) using a shared AES key and splits that key into Shamir shares.
///
/// # Behavior
/// - On first call, generates a new random AES-256 key and stores it in `AES_KEY_STORAGE`.
/// - On subsequent calls, reuses the same AES key from static storage (no regeneration).
/// - Encrypts each SURB using AES-256-GCM with a fixed 12-byte zero nonce.
/// - Signs each encrypted SURB with the provided Ed25519 keypair.
/// - Splits the AES key into `SHAMIR_TOTAL_SHARES` using Shamir’s Secret Sharing with threshold `SHAMIR_THRESHOLD`.
/// - Signs each Shamir share and returns them along with the encrypted SURBs.
///
/// # Parameters
/// * `surbs`: A slice of `ReplySurb` objects to encrypt.
/// * `keypair`: The Ed25519 keypair used for signing each encrypted SURB and Shamir share.
///
/// # Returns
/// A tuple of:
/// 1. `EncryptedSurbsWithSignature` - The encrypted SURBs paired with Ed25519 signatures.
/// 2. `Vec<ShamirSecretShare>` - The signed Shamir shares of the AES key.
///
/// # Panics
/// - If RSA keys are not loaded or unavailable.
/// - If AES key initialization or encryption fails (should not happen under normal conditions).
///
/// # Notes
/// - The AES key is stored only in memory. If the process restarts, a new key will be generated.
/// - Nonce is fixed to `[0u8; 12]` for simplicity. You can add a unique nonce and add it tot he encryptedsurbs struct
pub fn encrypt_surbs_and_split_key(
    surbs: &[ReplySurb],
    keypair: &nym_crypto::asymmetric::ed25519::KeyPair,
) -> (EncryptedSurbsWithSignature, Vec<ShamirSecretShare>) {
    // Ensure RSA keys are loaded (panic if unavailable)
    if let Err(e) = load_rsa_keys_from_folder_once() {
        panic!("Failed to load RSA keys: {}", e);
    }

    // Access RSA key storage
    let stored_keys = RSA_KEYS.lock().unwrap();
    let rsa_keys = stored_keys.as_ref().expect("RSA keys should be initialized");

    // --- AES Key Generation or Retrieval ---

    // Lock the static AES key storage
    let mut aes_key_guard = AES_KEY_STORAGE.lock().unwrap();

    // Check if we already have an AES key stored
    if aes_key_guard.is_none() {
        // First call: generate a fresh random 32-byte AES key
        let mut new_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut new_key);
        println!("[INFO] Generated new AES key (first use)");
        *aes_key_guard = Some(new_key);
    } else {
        // Subsequent calls: reuse the existing AES key
        println!("[INFO] Reusing existing AES key from static storage");
    }

    // Clone AES key for local usage
    let aes_key = aes_key_guard.unwrap();

    // --- AES-GCM Encryption Setup ---

    // Initialize AES-GCM cipher with the AES key
    let cipher = Aes256Gcm::new_from_slice(&aes_key).unwrap();

    // Use a fixed 12-byte nonce (all zeros). In production, consider random nonces if not reusing key.
    let nonce_bytes = [0u8; 12];
    let nonce = Nonce::from_slice(&nonce_bytes);

    // --- Encrypt SURBs and sign them ---

    let mut encrypted_surbs = Vec::new();

    for surb in surbs {
        // Serialize SURB to bytes
        let surb_bytes = surb.to_bytes();

        // Encrypt SURB using AES-GCM
        let ciphertext = cipher.encrypt(nonce, surb_bytes.as_ref()).unwrap();

        // Sign the ciphertext with Ed25519 private key
        let signature = keypair.private_key().sign(&ciphertext);

        // Store (ciphertext, signature) pair
        encrypted_surbs.push((ciphertext, signature));
    }

    let encrypted_with_signatures = EncryptedSurbsWithSignature {
        surbs_with_signatures: encrypted_surbs,
    };

    // --- Shamir Secret Sharing ---

    // Split the AES key into Shamir shares
    let shares_raw = split_key_into_shares(&aes_key, SHAMIR_THRESHOLD, SHAMIR_TOTAL_SHARES);

    let mut signed_shares = Vec::new();

    // Sign each Shamir share
    for (i, share) in shares_raw.into_iter().enumerate() {
        let rsa_key = rsa_keys
            .get(0)
            .expect("Not enough RSA keys provided for Shamir shares")
            .clone();

        let signed_share = sign_shamir_share(share, (i + 1) as u32, keypair);
        signed_shares.push(signed_share);
    }

    // Return encrypted SURBs and signed Shamir shares
    (encrypted_with_signatures, signed_shares)
}



#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShamirSecretShare {
    /// The secret share itself (e.g., fragment of the full secret)
    pub secret: Vec<u8>,
    /// The Ed25519 public key of the entity generating the share
    pub public_key: nym_crypto::asymmetric::ed25519::PublicKey,
    /// The digital signature over the share
    pub signature: nym_crypto::asymmetric::ed25519::Signature,
    /// The index/rank of this share (e.g., 1st, 2nd, 3rd)
    pub rank: u32,
}

impl ShamirSecretShare {
    /// Creates a new signed Shamir secret share and attaches the appropriate RSA public key.
    ///
    /// - `secret`: The secret share data.
    /// - `rank`: The rank (1-based index).
    /// - `keypair`: Ed25519 keypair for signing.
    ///
    /// Automatically fetches RSA keys (loads once into static).
    pub fn new_signed(
        secret: Vec<u8>,
        rank: u32,
        keypair: &nym_crypto::asymmetric::ed25519::KeyPair,
    ) -> Self {
        // Ensure RSA keys are loaded
        load_rsa_keys_from_folder_once().expect("Failed to load RSA keys");

        // Access cached RSA keys
        let keys_guard = RSA_KEYS.lock().unwrap();
        let keys = keys_guard.as_ref().expect("RSA keys not initialized");

        // Determine RSA key index: skip first key (main key), so rank 1 → key1
        let rsa_index = rank as usize; // rank 1 = key1, rank 2 = key2, etc.
        if rsa_index >= keys.len() {
            panic!(
                "Not enough RSA keys loaded. Needed index {}, available {}.",
                rsa_index,
                keys.len()
            );
        }
        let rsa_key = keys[rsa_index].clone();

        // Prepare data to sign
        #[derive(Serialize)]
        struct Signable {
            secret: Vec<u8>,
            rank: u32,
        }

        let signable = Signable {
            secret: secret.clone(),
            rank,
        };

        let bytes_to_sign = bincode::serialize(&signable).expect("Failed to serialize for signing");
        let signature = keypair.private_key().sign(&bytes_to_sign);

        ShamirSecretShare {
            secret,
            public_key: keypair.public_key().clone(),
            signature,
            rank,
        }
    }

    /// Verifies the Ed25519 signature of this Shamir secret share.
    pub fn verify(&self) -> bool {
        #[derive(Serialize)]
        struct Signable {
            secret: Vec<u8>,
            rank: u32,
        }

        let signable = Signable {
            secret: self.secret.clone(),
            rank: self.rank,
        };

        let message_bytes =
            bincode::serialize(&signable).expect("Failed to serialize for verification");

        self.public_key.verify(&message_bytes, &self.signature).is_ok()
    }
}



#[derive(Clone, Serialize, Deserialize,Debug)]
pub struct BlindSignatureForSecret {
    pub secret_index: u8,
    pub signature: num_bigint_dig::BigUint,
    pub random_id: [u8; 16], // κάθε υπογραφή κρατάει το δικό της random ID
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BlindSignaturesBundle {
    pub main_signature: num_bigint_dig::BigUint,
    pub main_rsa_public_key: RsaPublicKey,
    pub secret_signatures: Vec<BlindSignatureForSecret>,
    pub main_random_id: [u8; 16], // <-- ΝΕΟ για main
}
/// Retrieve a `BlindSignatureForSecret` for a given Ed25519 key and rank.
/// 
/// # Arguments
/// * `ed25519_pubkey` - The Ed25519 public key identifying the bundle
/// * `rank` - The secret_index to search for
///
/// # Returns
/// * `Some(BlindSignatureForSecret)` if found
/// * `None` otherwise
pub fn get_blind_signature_for_secret(
    ed25519_pubkey: &PublicKey,
    rank: u8,
) -> Option<BlindSignatureForSecret> {
    let map = BLIND_SIGNATURES_BUNDLES.lock().ok()?;
    let key_bytes = ed25519_pubkey.to_bytes().to_vec();
    let bundle = map.get(&key_bytes)?;

    bundle
        .secret_signatures
        .iter()
        .find(|sig| sig.secret_index == rank)
        .cloned()
}


/// Loads an RSA public key from a PEM file.
pub fn load_public_key_from_pem(path: &str) -> Result<RsaPublicKey, Box<dyn std::error::Error>> {
    let pem: String = fs::read_to_string(path)?;
    Ok(RsaPublicKey::from_public_key_pem(&pem)?)
}
pub fn load_rsa_keys_from_folder_once() -> Result<(), Box<dyn std::error::Error>> {
    let mut stored = RSA_KEYS.lock().unwrap();

    // If already loaded, do nothing
    if stored.is_some() {
        return Ok(());
    }

    let base_path = "../keys";

    // Generate filenames dynamically: first is "key", then "key1", "key2", etc.
    let mut key_files = Vec::new();
    key_files.push("key_pub.pem".to_string()); // main key
    for i in 1..=SHAMIR_TOTAL_SHARES {
        key_files.push(format!("shamir_key{}_pub.pem", i));
    }

    let mut keys = Vec::new();

    for file in key_files {
        let full_path = format!("{}/{}", base_path, file);
        match load_public_key_from_pem(&full_path) {
            Ok(public_key) => keys.push(public_key),
            Err(e) => {
                eprintln!("Could not load key file '{}': {}", full_path, e);
                std::process::exit(-3);
            }
        }
    }

    if keys.is_empty() {
        return Err("No RSA keys could be loaded from ../keys".into());
    }

    *stored = Some(keys);
    Ok(())
}



/// Descriptor representing configuration of the anonymous service.
/// Includes Shamir secret count, RSA verification key, and Ed25519 public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OscarWildeAnonymousServiceDescriptor {//Prepei na valo ipografi
    /// Number of Shamir secret shares required
    pub shamir_shares: u32,
    /// RSA public key used to verify blind signatures
    pub rsa_verification_key: RsaPublicKey,
    /// Ed25519 public key used for general verification/authentication
    pub ed25519_public_key: nym_crypto::asymmetric::ed25519::PublicKey,
    pub signature: nym_crypto::asymmetric::ed25519::Signature,

}
impl OscarWildeAnonymousServiceDescriptor {
    /// Create and sign a new descriptor using the given Ed25519 keypair
    pub fn new_signed(
        shamir_shares: u32,
        rsa_verification_key: rsa::RsaPublicKey,
        keypair: &nym_crypto::asymmetric::ed25519::KeyPair,
    ) -> Self {
        // --- Step 1: Build temporary descriptor without signature ---
        let temp = OscarWildeAnonymousServiceDescriptor {
            shamir_shares: shamir_shares.clone(),
            rsa_verification_key: rsa_verification_key.clone(),
            ed25519_public_key: keypair.public_key().clone(),
            // Placeholder signature (will be replaced)
            signature: nym_crypto::asymmetric::ed25519::Signature::from_bytes(&[0u8; 64])
                .expect("Failed to create placeholder signature"),
        };

        // --- Step 2: Serialize data (without actual signature) ---
        let data: Vec<u8> = serde_json::to_vec(&temp).expect("Failed to serialize descriptor");

        // --- Step 3: Sign the serialized data with the private key ---
        let sig = keypair.private_key().sign(&data);

        // --- Step 4: Build final descriptor with real signature ---
        OscarWildeAnonymousServiceDescriptor {
            shamir_shares,
            rsa_verification_key,
            ed25519_public_key: keypair.public_key().clone(),
            signature: sig,
        }
    }



pub fn verify_signature(&self) -> bool {
    // Build descriptor with zeroed signature to generate the same serialized data
    let temp = OscarWildeAnonymousServiceDescriptor {
        shamir_shares: self.shamir_shares.clone(),
        rsa_verification_key: self.rsa_verification_key.clone(),
        ed25519_public_key: self.ed25519_public_key.clone(),
        signature: nym_crypto::asymmetric::ed25519::Signature::from_bytes(&[0u8; 64])
            .expect("Failed to create placeholder signature"),
    };

    // Serialize the data
    let data = serde_json::to_vec(&temp).expect("Failed to serialize descriptor");

    // Verify using correct argument order: (message, signature)
    self.ed25519_public_key.verify(&data, &self.signature).is_ok()
}

}

/// Global static list of descriptors (thread-safe).
lazy_static! {
    static ref DESCRIPTORS: Mutex<Vec<OscarWildeAnonymousServiceDescriptor>> = Mutex::new(Vec::new());
}


/// Adds a new descriptor to the static list.
///
/// # Arguments
/// * `descriptor` - The descriptor to add.
pub fn add_descriptor(descriptor: OscarWildeAnonymousServiceDescriptor) {
    let mut list = DESCRIPTORS.lock().expect("Failed to lock descriptors");
    list.push(descriptor);
}

/// Finds a descriptor by its Ed25519 public key.
///
/// # Arguments
/// * `key` - The Ed25519 public key to search for.
///
/// # Returns
/// * `Some(OscarWildeAnonymousServiceDescriptor)` if found, otherwise `None`.
pub fn find_descriptor_by_ed25519_key(
    key: &nym_crypto::asymmetric::ed25519::PublicKey,
) -> Option<OscarWildeAnonymousServiceDescriptor> {
    let list = DESCRIPTORS.lock().expect("Failed to lock descriptors");

    list.iter()
        .find(|desc| &desc.ed25519_public_key == key)
        .cloned()
}


lazy_static! {
    pub static ref BUFFERED_NYMHTTP_MESSAGES_DUE_INSUFFICIENT_SURBS: Mutex<
        HashMap<AnonymousSenderTag, Vec<(u32, Vec<u8>)>>
    > = Mutex::new(HashMap::new());
}



/// Inserts a serialized buffered message for a given anonymous sender tag, with the required number of SURBs.
pub fn insert_buffered_message_due_to_insufficient_surbs(
    tag: AnonymousSenderTag,
    surbs_required: u32,
    request_bytes: Vec<u8>,
) {
    let mut map = BUFFERED_NYMHTTP_MESSAGES_DUE_INSUFFICIENT_SURBS
        .lock()
        .expect("failed to lock BUFFERED_NYMHTTP_MESSAGES_DUE_INSUFFICIENT_SURBS");

    map.entry(tag)
        .or_default()
        .push((surbs_required, request_bytes));
}

/// Retrieves and removes a serialized buffered message requiring ≤ `available_surbs`.
pub fn get_buffered_message_if_sufficient_surbs(
    tag: &AnonymousSenderTag,
    available_surbs: u32,
) -> Option<(usize, Vec<u8>)> {
    let mut map = BUFFERED_NYMHTTP_MESSAGES_DUE_INSUFFICIENT_SURBS
        .lock()
        .expect("failed to lock BUFFERED_NYMHTTP_MESSAGES_DUE_INSUFFICIENT_SURBS");

    if let Some(entries) = map.get_mut(tag) {
        if let Some(pos) = entries.iter().position(|(req_surbs, _)| *req_surbs <= available_surbs) {
            let (required, bytes) = entries.remove(pos);
            if entries.is_empty() {
                map.remove(tag); // Cleanup
            }
            return Some((required as usize, bytes));
        }
    }

    None
}


pub fn encrypt_request_kind(
    kind: AnonymousServiceRequestKind,
    recipient_pubkey: &X25519PublicKey,
) -> AnonymousServiceRequestKind {
    let plaintext = bincode::serialize(&kind).expect("Serialization failed");

    let ephemeral_secret = EphemeralSecret::new(&mut OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

    let shared_secret = ephemeral_secret.diffie_hellman(recipient_pubkey);
    let aes_key = Sha256::digest(shared_secret.as_bytes());

    let mut iv = [0u8; AES_IV_SIZE];
    OsRng.fill_bytes(&mut iv);

    let mut cipher = AesCtr::new_from_slices(&aes_key, &iv).unwrap();
    let mut ciphertext = plaintext.clone();
    cipher.apply_keystream(&mut ciphertext);

    let mut output = Vec::new();
    output.extend_from_slice(ephemeral_public.as_bytes());
    output.extend_from_slice(&iv);
    output.extend_from_slice(&ciphertext);

    AnonymousServiceRequestKind::EncryptedContent(output)
}

pub fn decrypt_request_kind(
    encrypted: &AnonymousServiceRequestKind,
    recipient_secret: &X25519PrivateKey,
) -> Option<AnonymousServiceRequestKind> {
    let AnonymousServiceRequestKind::EncryptedContent(data) = encrypted else {
        println!("❌ Not an EncryptedContent variant");
        return None;
    };

    if data.len() < 32 + AES_IV_SIZE {
        println!("❌ Too short: data len is {} (expected at least {})", data.len(), 32 + AES_IV_SIZE);
        return None;
    }

    println!("✅ Passed size check");

    let (ephemeral_pub_bytes, rest) = data.split_at(32);
    let (iv, ciphertext) = rest.split_at(AES_IV_SIZE);

    let ephemeral_pub = X25519PublicKey::from(*array_ref!(ephemeral_pub_bytes, 0, 32));
    let shared_secret = recipient_secret.diffie_hellman(&ephemeral_pub);
    let aes_key = Sha256::digest(shared_secret.as_bytes());

    let mut decrypted = ciphertext.to_vec();
    let cipher = AesCtr::new_from_slices(&aes_key, iv);
    if cipher.is_err() {
        println!("❌ Failed to create AES-CTR cipher");
        return None;
    }

    cipher.unwrap().apply_keystream(&mut decrypted);
    println!("🔓 Decryption complete, attempting deserialization...");

    match bincode::deserialize::<AnonymousServiceRequestKind>(&decrypted) {
        Ok(val) => {
            println!("✅ Deserialization succeeded.");
            Some(val)
        }
        Err(e) => {
            println!("❌ Deserialization failed: {:?}", e);
            println!("🪵 Raw decrypted bytes: {:?}", decrypted);
            None
        }
    }
}



pub static RENDEZVOUS_KEYPAIRS: Lazy<Mutex<HashMap<Recipient, nym_crypto::asymmetric::ed25519::KeyPair>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

pub fn get_rendezvous_keypair(recipient: &Recipient) -> Option<nym_crypto::asymmetric::ed25519::KeyPair> {
    let map = RENDEZVOUS_KEYPAIRS.lock().ok()?;
    map.get(recipient).cloned()
}
pub fn create_rendezvous_keypair(recipient: Recipient) -> nym_crypto::asymmetric::ed25519::KeyPair {
    let new_keypair = nym_crypto::asymmetric::ed25519::KeyPair::new(&mut OsRng);
    let mut map = RENDEZVOUS_KEYPAIRS.lock().expect("Mutex poisoned");
    map.insert(recipient, new_keypair.clone());
    new_keypair
}
pub fn remove_rendezvous_keypair(recipient: &Recipient) -> Option<nym_crypto::asymmetric::ed25519::KeyPair> {
    let mut map = RENDEZVOUS_KEYPAIRS.lock().ok()?;
    map.remove(recipient)
}
/// Returns the rendezvous keypair for the given recipient if it exists.
/// Otherwise, creates a new keypair, stores it, and returns it.
pub fn get_or_create_rendezvous_keypair(
    recipient: Recipient,
) -> nym_crypto::asymmetric::ed25519::KeyPair {
    // Attempt to get existing keypair
    if let Some(existing) = get_rendezvous_keypair(&recipient) {
        return existing;
    }

    // Otherwise, create and insert new keypair
    create_rendezvous_keypair(recipient)
}

/// Stores messages indexed by their nonce, sent to the rendezvous point
pub static BufferedMessagesOfRendezvousPoint: Lazy<
    Mutex<HashMap<BigUint, AnonymousServiceRequest>>
> = Lazy::new(|| Mutex::new(HashMap::new()));

/// Insert a message into the buffer
pub fn insert_buffered_rendezvous_message(nonce: BigUint, request: AnonymousServiceRequest) {
    let mut map = BufferedMessagesOfRendezvousPoint
        .lock()
        .expect("BufferedMessagesOfRendezvousPoint mutex poisoned");
    map.insert(nonce, request);
}

/// Retrieve and remove a buffered message from the rendezvous point buffer
pub fn take_buffered_rendezvous_message(nonce: &BigUint) -> Option<AnonymousServiceRequest> {
    let mut map = BufferedMessagesOfRendezvousPoint
        .lock()
        .expect("BufferedMessagesOfRendezvousPoint mutex poisoned");
    map.remove(nonce)
}

pub static PendingAckFromRendezvousPoint: Lazy<
    Mutex<HashMap<BigUint, (AnonymousSenderTag, AnonymousServiceRequest)>>
> = Lazy::new(|| Mutex::new(HashMap::new()));

/// Inserts a pending acknowledgment with nonce as key.
pub fn insert_pending_ack(
    nonce: BigUint,
    tag: AnonymousSenderTag,
    request: AnonymousServiceRequest,
) {
    let mut map = PendingAckFromRendezvousPoint.lock().expect("mutex poisoned");
    map.insert(nonce, (tag, request));
}

/// Takes and removes the pending acknowledgment if present.
pub fn take_pending_ack(
    nonce: &BigUint,
) -> Option<(AnonymousSenderTag, AnonymousServiceRequest)> {
    let mut map = PendingAckFromRendezvousPoint.lock().expect("mutex poisoned");
    map.remove(nonce)
}


#[derive(Clone)]
pub struct Ed25519AssociatedData {
    pub x25519_keypair: X25519Keypair,//This is the keypair that will allow us to decrypt the packet at the rendevouz point.
    pub nonces: Vec<BigUint>, // We can have multiple rendevouz points per sender. 
}

#[derive(Clone)]
pub struct X25519Keypair {//This is the keypair that we store per person that we communicate anonymously. So each rendevouz point packet that is put there, will be encrypted by using this keypair
    pub private: X25519PrivateKey,
    pub public: X25519PublicKey,
}
//This is our map that will save the nonces and the keypairs that are stored with this sendertag
lazy_static! {
    pub static ref ED25519_ASSOCIATED_MAP: Mutex<
        HashMap<AnonymousSenderTag, Ed25519AssociatedData>
    > = Mutex::new(HashMap::new());
}

//This will check if we have a  keypair for a certain public key that corresponds to an anonymous person that we communicate.
pub fn get_or_insert_x25519_for_tag(tag: &AnonymousSenderTag) -> X25519Keypair {
    let mut map = ED25519_ASSOCIATED_MAP.lock().unwrap();

    if let Some(existing) = map.get(tag) {
        return existing.x25519_keypair.clone();
    }

    let private = X25519PrivateKey::new(&mut OsRng);
    let public = X25519PublicKey::from(&private);
    let keypair = X25519Keypair { private, public };

    map.insert(
        tag.clone(),
        Ed25519AssociatedData {
            x25519_keypair: keypair.clone(),
            nonces: vec![],
        },
    );

    keypair
}

pub fn insert_nonce_for_tag(tag: &AnonymousSenderTag, nonce: BigUint) {
    let mut map = ED25519_ASSOCIATED_MAP.lock().unwrap();

    if let Some(entry) = map.get_mut(tag) {
        if !entry.nonces.contains(&nonce) {
            entry.nonces.push(nonce);
        }
    } else {
        let private = X25519PrivateKey::new(&mut OsRng);
        let public = X25519PublicKey::from(&private);
        let keypair = X25519Keypair { private, public };

        map.insert(
            tag.clone(),
            Ed25519AssociatedData {
                x25519_keypair: keypair,
                nonces: vec![nonce],
            },
        );
    }
}
pub fn find_x25519_keypair_by_nonce(nonce: &BigUint) -> Option<X25519Keypair> {
    let map = ED25519_ASSOCIATED_MAP.lock().ok()?;

    for entry in map.values() {
        if entry.nonces.contains(nonce) {
            return Some(entry.x25519_keypair.clone());
        }
    }

    None
}

pub fn remove_nonce_for_tag(tag: &AnonymousSenderTag, nonce: &BigUint) {
    let mut map = ED25519_ASSOCIATED_MAP.lock().unwrap();

    if let Some(entry) = map.get_mut(tag) {
        entry.nonces.retain(|n| n != nonce);
    }
}


//We use different keypairs in order to overcome the danger of someone reading our key accross different applications and fingerprinting us.
lazy_static! {
    pub static ref KEYPAIR_MAP: Mutex<HashMap<PublicKey, nym_crypto::asymmetric::ed25519::KeyPair>> = Mutex::new(HashMap::new());
}

/// Inserts or replaces the KeyPair for a given PublicKey.
/// Takes a reference and clones the KeyPair to avoid consuming it.
pub fn insert_keypair(pubkey: &nym_crypto::asymmetric::ed25519::PublicKey, keypair: &nym_crypto::asymmetric::ed25519::KeyPair) {
    let mut map = KEYPAIR_MAP.lock().unwrap();
    map.insert(pubkey.clone(), keypair.clone());
    
}
/// Search for a keypair matching the given AnonymousSenderTag.
/// Returns a clone of (PublicKey, KeyPair) if found.
/// 
/// 
pub fn find_keypair_by_anonymous_tag(
    tag: AnonymousSenderTag,
) -> Option<(nym_crypto::asymmetric::ed25519::PublicKey, nym_crypto::asymmetric::ed25519::KeyPair)> {

    let map: MutexGuard<'_, std::collections::HashMap<PublicKey, nym_crypto::asymmetric::ed25519::KeyPair>> =
        KEYPAIR_MAP.lock().ok()?;

    for (pubkey, keypair) in map.iter() {
        if AnonymousSenderTag::from_pubkey(&pubkey.to_bytes()) == tag {
            return Some((pubkey.clone(), keypair.clone()));
        }
    }

    None
}
/// Returns the existing KeyPair for the given PublicKey (if any),
/// or generates and inserts a new one into the global map.
///
/// The AnonymousSenderTag is derived automatically from the provided PublicKey.
pub fn get_or_create_keypair_for_pubkey(
    pubkey: &nym_crypto::asymmetric::ed25519::PublicKey,
) -> nym_crypto::asymmetric::ed25519::KeyPair {
    // Derive the tag from the provided public key
    let tag = AnonymousSenderTag::from_pubkey(&pubkey.to_bytes());

    // Step 1: Check if a keypair already exists for this tag
    if let Some((_existing_pubkey, keypair)) = find_keypair_by_anonymous_tag(tag) {
        return keypair; // Return the existing keypair
    }
let mut rng = OsRng;

    // Step 2: Generate a new keypair (completely new)
    let new_keypair = nym_crypto::asymmetric::ed25519::KeyPair::new(&mut rng);

    // Step 3: Insert the new keypair into the map using the provided public key
    insert_keypair(pubkey, &new_keypair);

    // Step 4: Return the new keypair
    new_keypair
}



/// Returns the correct `AnonymousSenderTag` for communication. First we check if we are Anonymous service and we return the tag from our keypair.
/// If we are not, then the case is that a client communicates with an anonymouse service, so we search the corresponding keypair that we use for the anonymous communication, as for each anonymous service a different key is used, and from there we use calculate corresponding tag.
pub fn anonymous_service_tag_for_anonymous_communication(
    incoming_tag: AnonymousSenderTag,
) -> Option<AnonymousSenderTag> {
    if is_anonymous_service_mode_enabled() {
        let keypair_guard = STATIC_KEYPAIR.lock().ok()?;
        let keypair = keypair_guard.as_ref()?;
        let public_key = keypair.public_key();
        return Some(AnonymousSenderTag::from_pubkey(&public_key.to_bytes()));
    }

    let map = KEYPAIR_MAP.lock().ok()?;
    for (pubkey, keypair) in map.iter() {
        let tag_candidate = AnonymousSenderTag::from_pubkey(&pubkey.to_bytes());
        if tag_candidate == incoming_tag {
            let derived_tag =
                AnonymousSenderTag::from_pubkey(&keypair.public_key().to_bytes());
            return Some(derived_tag);
        }
    }

    None
}

/// Retrieves the KeyPair associated with a PublicKey, if any
pub fn get_keypair(pubkey: &nym_crypto::asymmetric::ed25519::PublicKey) -> Option<nym_crypto::asymmetric::ed25519::KeyPair> {
    let map = KEYPAIR_MAP.lock().unwrap();
    map.get(pubkey).cloned()
}
/// Checks if the given AnonymousSenderTag corresponds to any public key stored in KEYPAIR_MAP. This is used for when requesting SURBs. Maybe I could make a functionality that when it does not have 
pub fn sender_tag_corresponds_to_public_key(tag: &AnonymousSenderTag) -> bool {
    let map = KEYPAIR_MAP.lock().unwrap();

    map.keys().any(|pubkey| {
        let generated_tag = AnonymousSenderTag::from_pubkey(&pubkey.to_bytes());
        &generated_tag == tag
    })
}
//This is used by the authority, and uses this biguint to ask for more surbs. Its like a secret
lazy_static! {
    static ref BIGINT_MAP: Mutex<HashMap<nym_crypto::asymmetric::ed25519::PublicKey, BigUint>> = Mutex::new(HashMap::new());
}

/// Inserts or replaces the `BigUint` associated with a public key
pub fn insert_bigint_for_key(pk: nym_crypto::asymmetric::ed25519::PublicKey, bigint: BigUint) {
    let mut map = BIGINT_MAP.lock().unwrap();
    map.insert(pk, bigint);
}

/// Retrieves the `BigUint` associated with a public key, if any
pub fn get_bigint_for_key(pk: &nym_crypto::asymmetric::ed25519::PublicKey) -> Option<BigUint> {
    let map = BIGINT_MAP.lock().unwrap();
    map.get(pk).cloned()
}
//When we receive, it we know that a specific authority wants surbs.
pub static CRYPTO_NUMBERS_OF_AUTHORITIES: Lazy<Mutex<HashMap<Recipient, BigUint>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// Retrieve stored BigUint for a given recipient
pub fn get_crypto_number(recipient: &Recipient) -> Option<BigUint> {
    let map = CRYPTO_NUMBERS_OF_AUTHORITIES.lock().unwrap();
    map.get(recipient).cloned()
}
/// Generate a new random cryptographic-strength number and store it for the recipient
pub fn generate_and_store_crypto_number(recipient: &Recipient) -> BigUint {
    let mut rng = rand::thread_rng();

    // Generate a 2048-bit random number
    let new_number = rng.gen_biguint(2048);

    let mut map = CRYPTO_NUMBERS_OF_AUTHORITIES.lock().unwrap();
    map.insert(recipient.clone(), new_number.clone());

    new_number
}
pub fn find_recipient_by_crypto_number(nonce: &BigUint) -> Option<Recipient> {
    let map = CRYPTO_NUMBERS_OF_AUTHORITIES.lock().unwrap();
    map.iter()
        .find_map(|(recipient, stored_nonce)| {
            if stored_nonce == nonce {
                Some(recipient.clone())
            } else {
                None
            }
        })
}

pub fn generate_crypto_number()-> BigUint
{
    let mut rng = rand::thread_rng();
    // Generate a 2048-bit random number (adjust bit size as needed)
     let number=rng.gen_biguint(2048);

    number
}
pub static AUTHORITY_KEYPAIR: Lazy<Mutex<Option<Arc<nym_crypto::asymmetric::ed25519::KeyPair>>>> =
    Lazy::new(|| Mutex::new(None));

/// Initialize the authority keypair (store wrapped in Arc)
pub fn init_authority_keypair(keypair: nym_crypto::asymmetric::ed25519::KeyPair) {
    let mut stored = AUTHORITY_KEYPAIR.lock().unwrap();

    if stored.is_some() {
        eprintln!("⚠️ Authority keypair already initialized. Overwriting existing keypair.");
    }

    *stored = Some(Arc::new(keypair));
    println!("✅ Authority keypair initialized.");
}

/// Get a cloned KeyPair (deep clone) if available
pub fn get_authority_keypair() -> Option<nym_crypto::asymmetric::ed25519::KeyPair> {
    let stored = AUTHORITY_KEYPAIR.lock().unwrap();
    stored.as_ref().map(|arc_kp| (*arc_kp.clone()).clone())
}



//This will carry the keypair an anonymous service
pub static STATIC_KEYPAIR: Lazy<Mutex<Option<Arc<nym_crypto::asymmetric::ed25519::KeyPair>>>> = Lazy::new(|| Mutex::new(None));
/// This converts the given `KeyPair` into an `Arc` and stores it globally.
pub fn set_static_keypair(new_keypair: &nym_crypto::asymmetric::ed25519::KeyPair) {
    let mut global = STATIC_KEYPAIR.lock().expect("Failed to lock STATIC_KEYPAIR mutex");
    *global = Some(Arc::new(new_keypair.clone()));
}
/// Returns a cloned `Arc<KeyPair>` if it is initialized, otherwise `None`.
pub fn get_static_keypair() -> Option<Arc<nym_crypto::asymmetric::ed25519::KeyPair>> {
    let global = STATIC_KEYPAIR.lock().expect("Failed to lock STATIC_KEYPAIR mutex");
    global.clone()
}


#[derive(Debug, Clone)]
pub enum ClientRole {
    NormalClient,
    AnonymousService,
    Authority,
    OscarWildeAnonymousService,
}
pub fn get_anonymous_keypair() -> Option<Arc<nym_crypto::asymmetric::ed25519::KeyPair>> {
    if is_anonymous_service_mode_enabled() {
        let guard = STATIC_KEYPAIR.lock().ok()?;
        guard.clone()
    } else {
        None
    }
}

// Static mutable role variable with default value `NormalClient`

pub static CLIENT_ROLE: Lazy<Mutex<ClientRole>> = Lazy::new(|| Mutex::new(ClientRole::NormalClient));
type Hash = [u8; 32];

/// DHT-like storage for authority nodes
pub static AUTHORITY_DHT: Lazy<Mutex<Vec<(Hash, Recipient)>>> = Lazy::new(|| Mutex::new(Vec::new()));

/// Hash a public key into a 32-byte value
fn hash_public_key(pubkey: &PublicKey) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(pubkey.to_bytes());
    hasher.finalize().into()
}

/// Compute XOR distance between two hashes
fn xor_distance(a: &Hash, b: &Hash) -> BigUint {
    let mut xor_bytes = Vec::with_capacity(a.len());
    for (x, y) in a.iter().zip(b.iter()) {
        xor_bytes.push(x ^ y);
    }
    BigUint::from_bytes_be(&xor_bytes)
}

pub fn init_authority_addresses() {
    println!(
        "Please enter {} unique authority addresses (one per line):",
        N_CLOSEST_NODES
    );

    for i in 1..=N_CLOSEST_NODES {
        loop {
            print!("Authority address {}/{}: ", i, N_CLOSEST_NODES);
            io::stdout().flush().unwrap();

            let mut input_address = String::new();
            if io::stdin().read_line(&mut input_address).is_err() {
                eprintln!("❌ Failed to read input. Try again.");
                continue;
            }

            let trimmed = input_address.trim();

            match trimmed.parse::<Recipient>() {
                Ok(recipient) => {
                    // Generate hash from Recipient.client_identity
                    // Try adding, re-prompt if duplicate
                    if add_authority_address(recipient) {
                        break; // proceed to next input
                    } else {
                        continue; // re-ask for this slot
                    }
                }
                Err(_) => {
                    eprintln!("❌ Invalid address format. Please enter again.");
                }
            }
        }
    }

    println!(
        "✅ Successfully initialized DHT with {} unique authority addresses",
        N_CLOSEST_NODES
    );
}


/// Add a new authority node dynamically
pub fn add_authority_address(recipient: Recipient) -> bool {

    let hash = hash_public_key(recipient.identity());
    let mut dht = AUTHORITY_DHT.lock().unwrap();

    // Check for duplicate
    if dht.iter().any(|(existing_hash, _)| existing_hash == &hash) {
        eprintln!("⚠️ Authority address already added, please enter a different one.");
        return false;
    }

    dht.push((hash, recipient));
    true
}



const N_CLOSEST_NODES: usize = 3; // Adjust value as needed

/// Get N closest nodes to the given public key
pub fn get_authority_addresses(pubkey: &PublicKey) -> Vec<Recipient> {
    let target_hash = hash_public_key(pubkey);
    let dht = AUTHORITY_DHT.lock().unwrap();

    let mut sorted_nodes = dht.clone();
    sorted_nodes.sort_by_key(|(hash, _)| xor_distance(hash, &target_hash));

    sorted_nodes
        .iter()
        .take(N_CLOSEST_NODES)
        .map(|(_, r)| *r)
        .collect()
}
/// Get N closest nodes to the given public key.
/// 
/// # Arguments
/// * `pubkey` - Public key to find closest nodes for
/// * `n_closest` - How many closest nodes to return
pub fn get_authority_addresses_with_count(pubkey: &PublicKey, n_closest: usize) -> Vec<Recipient> {
    // Compute hash of the target public key
    let target_hash = hash_public_key(pubkey);

    // Lock the DHT (Distributed Hash Table) and clone it
    let dht = AUTHORITY_DHT.lock().unwrap();
    let mut sorted_nodes = dht.clone();

    // Sort by XOR distance to the target hash
    sorted_nodes.sort_by_key(|(hash, _)| xor_distance(hash, &target_hash));

    // Take the requested number of closest nodes
    sorted_nodes
        .iter()
        .take(n_closest)
        .map(|(_, r)| *r)
        .collect()
}
/// Return a random node from the DHT
pub fn get_intermediate_rendezvous_node() -> Option<Recipient> {
    let dht = AUTHORITY_DHT.lock().unwrap();
    let mut rng = rand::thread_rng();
    dht.choose(&mut rng).map(|(_, r)| *r)
}

// Function to set the role
pub fn set_client_role(role: ClientRole) {
    let mut current_role = CLIENT_ROLE.lock().unwrap();
    *current_role = role;
}

// Optional: Function to get current role
pub fn get_client_role() -> ClientRole {
    let current_role = CLIENT_ROLE.lock().unwrap();
    current_role.clone()
}

pub fn should_i_act_as_rendezvous_point() -> bool {
    let current_role = CLIENT_ROLE.lock().unwrap();
    matches!(*current_role, ClientRole::Authority)
}



pub fn is_normal_client() -> bool {
    let current_role = CLIENT_ROLE.lock().unwrap();
    matches!(*current_role, ClientRole::NormalClient)
}


pub fn is_anonymous_service_mode_enabled() -> bool {
    let current_role = CLIENT_ROLE.lock().unwrap();
    matches!(
        *current_role,
        ClientRole::AnonymousService | ClientRole::OscarWildeAnonymousService
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAppRequestPayload {
    pub method: String,               // e.g., "GET", "POST"
    pub path: String,                 // e.g., "/api/login"
    pub headers: Option<HashMap<String, String>>, // Optional headers
    pub body: Option<String>,         // Optional body (JSON, form, etc.)
    pub content_type: String,         // "json", "form", "plain", "binary"
    pub http_version: String,         // e.g., "HTTP/1.1"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnonymousServiceRequestKind {
    ReturnedOscarWildeDescriptorAndSurbs(Option<OscarWildeAnonymousServiceDescriptor>,EncryptedSurbsWithSignature,String),//It is returned to the client
    PostOscarWildeEncryptedSurbsWithSignature(OscarWildeAnonymousServiceDescriptor,EncryptedSurbsWithSignature,ShamirSecretShare),//This is when posting encryptedSurbsWithSignature.
    PostOscarExtraWildeEncryptedSurbsWithSignature(nym_crypto::asymmetric::ed25519::PublicKey,EncryptedSurbsWithSignature),//This is when posting  extra encryptedSurbsWithSignature.
    ReturnedSecretsOfOscarWildeScheme(Option<ShamirSecretShare>,String),//This Is Returned to the client
    RequestForShamirSecretShare(nym_crypto::asymmetric::ed25519::PublicKey,BlindSignatureForSecret),
    EncryptedContent(Vec<u8>),//This is stored at the rendevouz point
    WebAppRequest(WebAppRequestPayload),//Asking to perform a webapp request
    WebAppResponse(Vec<u8>),//Returning the response of the webapp
    CanYouEstablishRendezvousPointRequestAndAskingToPutThereSomeSurbs {
        amount: u32,
        x25519_pubkey: X25519PublicKey, // The encryption key that will encrypt the content in the rendevouz
    },
    AcknowledgementOfEstablishingRendevouzPoint{nonce_of_packet_acknowledgment: BigUint},//The rendevouz point responses that the packet with nonce has been established and it can save some data there. Maybe I can add and an expiration date 
    RendezvousSurbResponse { surbs: Vec<ReplySurb> },//Here are some SURBs returned from the rendevouz point
    RendezvousGeneralPacketResponse { data: Vec<u8> },//Here are some general data that are returned by the RendevouzPoint
    RendezvousPoint {//Here is the rendevouz point, the amount of surbs need for retrieving the packet and the information of the packet to ask for.
        amount_to_receive: u32,
        recipient: Recipient,
        nonce_of_packet_stored_there: BigUint,
    },
    CanYouGiveMeThePacketWithThisNonce {//Here is the rendevouz point, the amount of surbs need for retrieving the packet and the information of the packet to ask for.
            nonce: BigUint,//I am asking about the packet with this nonce.
        },
    PostSomeMoreSURBsToMyNode {//Here the authority ask 
            nonce: BigUint,//This is my secret
        },
    PostingSurbsStatus {//Here the authority ask 
            success: Vec<u8>,
            nonce: BigUint,//This is my secret
        },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymousServiceRequest {
    pub sender_tag: nym_crypto::asymmetric::ed25519::PublicKey,
    pub kind: AnonymousServiceRequestKind,
    pub signature: nym_crypto::asymmetric::ed25519::Signature,
    pub nonce: BigUint,
    pub oscar_wilde_authorization_proof: Option<BlindSignatureForSecret>,
}

impl AnonymousServiceRequest {

    pub fn new_signed(
        keypair: &nym_crypto::asymmetric::ed25519::KeyPair,
        kind: AnonymousServiceRequestKind,
        nonce: BigUint,
    ) -> Self {
        let sender_tag = keypair.public_key().clone();

        #[derive(Serialize)]
        struct Signable<'a> {
            sender_tag: &'a nym_crypto::asymmetric::ed25519::PublicKey,
            kind: &'a AnonymousServiceRequestKind,
            nonce: &'a BigUint,
        }

        let signable = Signable {
            sender_tag: &sender_tag,
            kind: &kind,
            nonce: &nonce,
        };

        let bytes_to_sign =
            bincode::serialize(&signable).expect("failed to serialize signable struct");

        let signature = keypair.private_key().sign(&bytes_to_sign);

        AnonymousServiceRequest {
            sender_tag,
            kind,
            signature,
            nonce,
            oscar_wilde_authorization_proof: None,
        }
    }
 pub fn new_signed_for_oscar_wilde(
        keypair: &nym_crypto::asymmetric::ed25519::KeyPair,
        kind: AnonymousServiceRequestKind,
        nonce: BigUint,
        proof: BlindSignatureForSecret,
    ) -> Self {
        let sender_tag = keypair.public_key().clone();

        #[derive(Serialize)]
        struct Signable<'a> {
            sender_tag: &'a nym_crypto::asymmetric::ed25519::PublicKey,
            kind: &'a AnonymousServiceRequestKind,
            nonce: &'a BigUint,
        }

        let signable = Signable {
            sender_tag: &sender_tag,
            kind: &kind,
            nonce: &nonce,
        };

        let bytes_to_sign =
            bincode::serialize(&signable).expect("failed to serialize signable struct");

        let signature = keypair.private_key().sign(&bytes_to_sign);

        AnonymousServiceRequest {
            sender_tag,
            kind,
            signature,
            nonce,
            oscar_wilde_authorization_proof: Some(proof),
        }
    }

    pub fn verify(&self) -> bool {
        #[derive(Serialize)]
        struct Signable<'a> {
            sender_tag: &'a nym_crypto::asymmetric::ed25519::PublicKey,
            kind: &'a AnonymousServiceRequestKind,
            nonce: &'a BigUint,
        }

        let signable = Signable {
            sender_tag: &self.sender_tag,
            kind: &self.kind,
            nonce: &self.nonce,
        };

        let message_bytes =
            bincode::serialize(&signable).expect("failed to serialize for verification");

        self.sender_tag.verify(&message_bytes, &self.signature).is_ok()
    }
    /// Encrypts any `AnonymousServiceRequestKind` variant using X25519 public key.
    ///     /// Encrypts the `kind` field using the recipient's X25519 public key.
    /// Returns a new AnonymousServiceRequest with the `EncryptedContent` kind.

    pub fn encrypt_for_recipient(mut self, recipient_pubkey: &X25519PublicKey) -> Self {
        // 1. Serialize the enum
        let plaintext = bincode::serialize(&self).expect("serialization failed");

        // 2. Ephemeral keypair
        let ephemeral_secret = X25519PrivateKey::new(&mut OsRng);
        let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret);

        // 3. ECDH shared secret
        let shared_secret = ephemeral_secret.diffie_hellman(recipient_pubkey);
        let aes_key = Sha256::digest(shared_secret.as_bytes());

        // 4. Generate random IV
        let mut iv = [0u8; AES_IV_SIZE];
        OsRng.fill_bytes(&mut iv);

        // 5. AES encrypt
        let mut ciphertext = plaintext.clone();
        let mut cipher = AesCtr::new_from_slices(&aes_key, &iv).unwrap();
        cipher.apply_keystream(&mut ciphertext);

        // 6. Combine [ephemeral_pub || iv || ciphertext]
        let mut output = Vec::new();
        output.extend_from_slice(ephemeral_pub.as_bytes());
        output.extend_from_slice(&iv);
        output.extend_from_slice(&ciphertext);

        self.kind=AnonymousServiceRequestKind::EncryptedContent(output);
        self

    }

    /// Decrypts a `AnonymousServiceRequestKind::EncryptedContent` into its original form
    pub fn decrypt_encrypted_content(
        encrypted: &AnonymousServiceRequestKind,
        recipient_secret: &X25519PrivateKey,
    ) -> Option<AnonymousServiceRequestKind> {
        let AnonymousServiceRequestKind::EncryptedContent(data) = encrypted else {
            return None;
        };

        if data.len() < 32 + AES_IV_SIZE {
            return None;
        }

        let (ephemeral_pub_bytes, rest) = data.split_at(32);
        let (iv, ciphertext) = rest.split_at(AES_IV_SIZE);
        let ephemeral_pub = X25519PublicKey::from(*arrayref::array_ref!(ephemeral_pub_bytes, 0, 32));

        let shared_secret = recipient_secret.diffie_hellman(&ephemeral_pub);
        let aes_key = Sha256::digest(shared_secret.as_bytes());

        let mut decrypted = ciphertext.to_vec();
        let mut cipher = AesCtr::new_from_slices(&aes_key, iv).unwrap();
        cipher.apply_keystream(&mut decrypted);

        bincode::deserialize(&decrypted).ok()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("serialization failed")
    }

    pub fn from_bytes_(bytes: &[u8]) -> Option<Self> {
        bincode::deserialize(bytes).ok()
    }
}

impl fmt::Display for AnonymousServiceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "AnonymousServiceRequest {{")?;
        writeln!(f, "  sender_tag: {:?}", self.sender_tag)?;
        writeln!(f, "  nonce: {}", self.nonce)?;
        writeln!(f, "  signature: {:?}", self.signature)?;
        writeln!(f, "  kind: {}", self.kind)?;
        writeln!(f, "}}")
    }
}
impl fmt::Display for AnonymousServiceRequestKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnonymousServiceRequestKind::ReturnedOscarWildeDescriptorAndSurbs(descriptor, surbs, msg) => {
                        writeln!(f, "ReturnedOscarWildeDescriptorAndSurbs:")?;
                        writeln!(f, "  Descriptor: {:?}", descriptor)?;
                        writeln!(f, "  SURBs count: {}", surbs.surbs_with_signatures.len())?;
                        writeln!(f, "  Message: {}", msg)
                    }
            AnonymousServiceRequestKind::PostOscarWildeEncryptedSurbsWithSignature(descriptor, surbs, share) => {
                        writeln!(f, "PostOscarWildeEncryptedSurbsWithSignature:")?;
                        writeln!(f, "  Descriptor: {:?}", descriptor)?;
                        writeln!(f, "  SURBs count: {}", surbs.surbs_with_signatures.len())?;
                        writeln!(f, "  Shamir Share Rank: {}", share.rank)
                    }
            AnonymousServiceRequestKind::ReturnedSecretsOfOscarWildeScheme(share, str) => {
                        writeln!(f, "ReturnedSecretsOfOscarWildeScheme:")?;
                        writeln!(
                            f,
                            "  Share: {}",
                            if share.is_some() { "Present" } else { "None" }
                        )?;
                        writeln!(f, "  Status: {}", str)
                    }
            AnonymousServiceRequestKind::RequestForShamirSecretShare(pubkey, blind_sig) => {
                        writeln!(f, "RequestForShamirSecretShare:")?;
                        writeln!(f, "  Public Key: {:?}", pubkey)?;
                        writeln!(f, "  Blind Signature: {:?}", blind_sig)
                    }
            AnonymousServiceRequestKind::EncryptedContent(data) => {
                        let preview = if data.len() > 16 {
                            format!("{}... ({} bytes)", hex::encode(&data[..16]), data.len())
                        } else {
                            hex::encode(data)
                        };
                        writeln!(f, "EncryptedContent [Preview: {}]", preview)
                    }
            AnonymousServiceRequestKind::WebAppRequest(payload) => {
                        writeln!(f, "WebAppRequest:")?;
                        writeln!(f, "  Method: {}", payload.method)?;
                        writeln!(f, "  Path: {}", payload.path)?;
                        writeln!(f, "  Headers: {:?}", payload.headers)?;
                        writeln!(f, "  Body ({} bytes): {}", payload.body.as_ref().map_or(0, |b| b.len()), payload.body.as_deref().unwrap_or("<empty>"))
                    }
            AnonymousServiceRequestKind::WebAppResponse(data) => {
                        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(data) {
                            writeln!(f, "WebAppResponse (JSON): {}", json)
                        } else {
                            writeln!(f, "WebAppResponse (raw, {} bytes)", data.len())
                        }
                    }
            AnonymousServiceRequestKind::CanYouEstablishRendezvousPointRequestAndAskingToPutThereSomeSurbs { amount, x25519_pubkey } => {
                        writeln!(f, "CanYouEstablishRendezvousPointRequestAndAskingToPutThereSomeSurbs:")?;
                        writeln!(f, "  Amount: {}", amount)?;
                        writeln!(f, "  X25519 Pubkey: {:?}", x25519_pubkey)
                    }
            AnonymousServiceRequestKind::AcknowledgementOfEstablishingRendevouzPoint { nonce_of_packet_acknowledgment } => {
                        writeln!(f, "AcknowledgementOfEstablishingRendevouzPoint:")?;
                        writeln!(f, "  Nonce: {}", nonce_of_packet_acknowledgment)
                    }
            AnonymousServiceRequestKind::RendezvousSurbResponse { surbs } => {
                        writeln!(f, "RendezvousSurbResponse ({} SURBs)", surbs.len())
                    }
            AnonymousServiceRequestKind::RendezvousGeneralPacketResponse { data } => {
                        writeln!(f, "RendezvousGeneralPacketResponse ({} bytes raw)", data.len())
                    }
            AnonymousServiceRequestKind::RendezvousPoint { amount_to_receive, recipient, nonce_of_packet_stored_there } => {
                        writeln!(f, "RendezvousPoint:")?;
                        writeln!(f, "  Amount to receive: {}", amount_to_receive)?;
                        writeln!(f, "  Recipient: {:?}", recipient)?;
                        writeln!(f, "  Nonce: {}", nonce_of_packet_stored_there)
                    }
            AnonymousServiceRequestKind::CanYouGiveMeThePacketWithThisNonce { nonce } => {
                        writeln!(f, "CanYouGiveMeThePacketWithThisNonce: nonce={}", nonce)
                    }
            AnonymousServiceRequestKind::PostSomeMoreSURBsToMyNode { nonce } => {
                        writeln!(f, "PostSomeMoreSURBsToMyNode: nonce={}", nonce)
                    }
            AnonymousServiceRequestKind::PostingSurbsStatus { success, nonce } => {
                        writeln!(f, "PostingSurbsStatus: success={} nonce={}", String::from_utf8_lossy(success), nonce)
                    }
AnonymousServiceRequestKind::PostOscarExtraWildeEncryptedSurbsWithSignature(public_key, encrypted_surbs_with_signature) => {
                        writeln!(f, "PostOscarExtraWildeEncryptedSurbsWithSignature: pubkey={:?}", public_key)
}
        }
    }
}



// TODO: move that error elsewhere since it seems to be contaminating different files
#[derive(Debug, Error)]
pub enum PreparationError {
    #[error(transparent)]
    NymTopologyError(#[from] NymTopologyError),

    #[error("message too long for a single SURB, splitting into {fragments} fragments.")]
    MessageTooLongForSingleSurb { fragments: usize },

    #[error(
        "not enough reply SURBs to send the message, available: {available} required: {required}."
    )]
    NotEnoughSurbs { available: usize, required: usize },
    
    #[error("{0}")]
    Generic(String), 

}

impl PreparationError {
    fn return_surbs(self, returned_surbs: Vec<ReplySurb>) -> SurbWrappedPreparationError {
        SurbWrappedPreparationError::Preparation {
            source: self,
            returned_surbs: Some(returned_surbs),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SurbWrappedPreparationError {
    #[error("Failed to prepare packets - {source}. {} reply surbs will be returned", .returned_surbs.as_ref().map(|s| s.len()).unwrap_or_default())]
    Preparation {
        #[source]
        source: PreparationError,
        returned_surbs: Option<Vec<ReplySurb>>,
    },

    #[error("Revealing the gateway is not allowed in anonymous mode")]
    NotAllowedForAnonymousMode,
}


impl<T> From<T> for SurbWrappedPreparationError
where
    T: Into<PreparationError>,
{
    fn from(err: T) -> Self {
        SurbWrappedPreparationError::Preparation {
            source: err.into(),
            returned_surbs: None,
        }
    }
}

impl SurbWrappedPreparationError {
    pub fn return_unused_surbs(
        self,
        surb_storage: &ReceivedReplySurbsMap,
        target: &AnonymousSenderTag,
    ) -> PreparationError {
        match self {
            SurbWrappedPreparationError::Preparation {
                source,
                returned_surbs,
            } => {
                if let Some(surbs) = returned_surbs {
                    surb_storage.insert_surbs(target, surbs);
                }
                source
            }
            SurbWrappedPreparationError::NotAllowedForAnonymousMode => {
                // Log or fallback
                PreparationError::Generic("SURB not allowed for anonymous mode".into())
            }
        }
    }
}


#[derive(Clone)]
pub struct Config {
    /// Key used to decrypt contents of received SURBAcks
    ack_key: Arc<AckKey>,

    /// Address of this client which also represent an address to which all acknowledgements
    /// and surb-based are going to be sent.
    sender_address: Recipient,

    /// Specify whether route selection should be determined by the packet header.
    deterministic_route_selection: bool,

    /// Indicates whether to mix hops or not. If mix hops are enabled, traffic
    /// will be routed as usual, to the entry gateway, through three mix nodes, egressing
    /// through the exit gateway. If mix hops are disabled, traffic will be routed directly
    /// from the entry gateway to the exit gateway, bypassing the mix nodes.
    disable_mix_hops: bool,

    /// Average delay a data packet is going to get delay at a single mixnode.
    average_packet_delay: Duration,

    /// Average delay an acknowledgement packet is going to get delay at a single mixnode.
    average_ack_delay: Duration,

    /// Primary predefined packet size used for the encapsulated messages.
    primary_packet_size: PacketSize,

    /// Optional secondary predefined packet size used for the encapsulated messages.
    secondary_packet_size: Option<PacketSize>,

    /// Specify whether any constructed reply surbs should use the legacy format,
    /// where the payload keys are explicitly attached rather than using the seeds
    pub use_legacy_sphinx_format: bool,
}

impl Config {
    pub fn new(
        ack_key: Arc<AckKey>,
        sender_address: Recipient,
        average_packet_delay: Duration,
        average_ack_delay: Duration,
        deterministic_route_selection: bool,
        use_legacy_reply_surb_format: bool,
    ) -> Self {
        Config {
            ack_key,
            sender_address,
            deterministic_route_selection,
            average_packet_delay,
            average_ack_delay,
            primary_packet_size: PacketSize::default(),
            secondary_packet_size: None,
            use_legacy_sphinx_format: use_legacy_reply_surb_format,
            disable_mix_hops: false,
        }
    }

    /// Allows setting non-default size of the sphinx packets sent out.
    pub fn with_custom_primary_packet_size(mut self, packet_size: PacketSize) -> Self {
        self.primary_packet_size = packet_size;
        self
    }

    /// Allows setting non-default size of the sphinx packets sent out.
    pub fn with_custom_secondary_packet_size(mut self, packet_size: Option<PacketSize>) -> Self {
        self.secondary_packet_size = packet_size;
        self
    }

    /// Configure whether messages senders using this config should use mix hops or not when sending messages.
    pub fn disable_mix_hops(mut self, disable_mix_hops: bool) -> Self {
        self.disable_mix_hops = disable_mix_hops;
        self
    }
}

#[derive(Clone)]
pub struct FragmentWithMaxRetransmissions {
    pub fragment: Fragment,
    pub max_retransmissions: MaxRetransmissions,
}

#[derive(Clone)]
pub struct MessageHandler<R> {
    pub config: Config,//I've made it public to be able to use it in reply controller
    rng: R,
    pub message_preparer: MessagePreparer<R>,//done it public for being able to use it from reply controller
    action_sender: AckActionSender,
    real_message_sender: BatchRealMessageSender,
    topology_access: TopologyAccessor,
    reply_key_storage: SentReplyKeys,
    tag_storage: UsedSenderTags,
    task_client: TaskClient,
    pub reply_controller: Option<Arc<ReplyController<R>>>, // added this
}

impl<R> MessageHandler<R>
where
    R: CryptoRng + Rng,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Config,
        rng: R,
        action_sender: AckActionSender,
        real_message_sender: BatchRealMessageSender,
        topology_access: TopologyAccessor,
        reply_key_storage: SentReplyKeys,
        tag_storage: UsedSenderTags,
        task_client: TaskClient,
    ) -> Self
    where
        R: Copy,
    {
        let message_preparer = MessagePreparer::new(
            rng,
            config.deterministic_route_selection,
            config.sender_address,
            config.average_packet_delay,
            config.average_ack_delay,
            config.use_legacy_sphinx_format,
            config.disable_mix_hops,
        );
        MessageHandler {
            config,
            rng,
            message_preparer,
            action_sender,
            real_message_sender,
            topology_access,
            reply_key_storage,
            tag_storage,
            task_client,
        reply_controller: None, 
        }
    }
pub fn set_reply_controller(&mut self, controller: Arc<ReplyController<R>>) {
    self.reply_controller = Some(controller);
}
pub fn create_a_random_tag(&mut self) -> AnonymousSenderTag {
    AnonymousSenderTag::new_random(&mut self.rng)
}

pub fn get_or_create_sender_tag(&mut self, recipient: &Recipient) -> AnonymousSenderTag {
    // Step 1: Rendezvous point check
    if let Some(keypair) = {
        let mut map = RENDEZVOUS_KEYPAIRS.lock().expect("Mutex poisoned");
        map.get(recipient).cloned()
    } {
        //I should remove it when the full packet is received.
        println!("✅ Found and removed KeyPair for recipient, using it to generate AnonymousSenderTag");
        return AnonymousSenderTag::from_pubkey(&keypair.public_key().to_bytes());
    }

    // Step 2: Special client role check
    if matches!(
        get_client_role(),
        ClientRole::AnonymousService | ClientRole::OscarWildeAnonymousService
    ) {
        println!("Client role is AnonymousService or OscarWildeAnonymousService, returning sender tag from keypair");

        // Use STATIC_KEYPAIR for deterministic tag
        let static_kp_guard = STATIC_KEYPAIR.lock().unwrap();
        if let Some(kp) = static_kp_guard.as_ref() {
            return AnonymousSenderTag::from_pubkey(&kp.public_key().to_bytes());
        } else {
            // Safety fallback: generate random if no static keypair is set
            return AnonymousSenderTag::new_random(&mut self.rng);
        }
    }

    // Step 3: Try to get existing tag from storage
    if let Some(existing) = self.tag_storage.try_get_existing(recipient) {
        trace!("we already had sender tag for {recipient}");
        existing
    } else {
            return AnonymousSenderTag::new_random(&mut self.rng);
    }
}




    fn get_topology<'a>(
        &self,
        permit: &'a TopologyReadPermit<'a>,
    ) -> Result<&'a NymRouteProvider, PreparationError> {
        match permit.try_get_valid_topology_ref(&self.config.sender_address, None) {
            Ok(topology_ref) => Ok(topology_ref),
            Err(err) => {
                warn!("Could not process the packet - the network topology is invalid - {err}");
                Err(err.into())
            }
        }
    }

    pub fn optimal_packet_size(&self, msg: &NymMessage) -> PacketSize {
        // if secondary packet was never set, then it's obvious we have to use the primary packet
        let Some(secondary_packet) = self.config.secondary_packet_size else {
            trace!("only primary packet size is available");
            return self.config.primary_packet_size;
        };

        let primary_count = msg.required_packets(self.config.primary_packet_size);
        let secondary_count = msg.required_packets(secondary_packet);
        println!("This message would require: {primary_count} primary packets or {secondary_count} secondary packets...");

        trace!("This message would require: {primary_count} primary packets or {secondary_count} secondary packets...");
        // if there would be no benefit in using the secondary packet - use the primary (duh)
        if primary_count <= secondary_count {
            trace!("so choosing primary for this message");
            self.config.primary_packet_size
        } else {
            trace!("so choosing secondary for this message");
            secondary_packet
        }
    }

    pub async fn generate_reply_surbs_with_keys(
        &mut self,
        amount: usize,
    ) -> Result<(Vec<ReplySurb>, Vec<SurbEncryptionKey>), PreparationError> {
        let topology_permit = self.topology_access.get_read_permit().await;
        let topology = self.get_topology(&topology_permit)?;

        let reply_surbs = self.message_preparer.generate_reply_surbs(
            self.config.use_legacy_sphinx_format,
            amount,
            topology,
        )?;

        let reply_keys = reply_surbs
            .iter()
            .map(|s| *s.encryption_key())
            .collect::<Vec<_>>();

        Ok((reply_surbs, reply_keys))
    }

    pub async fn try_send_single_surb_message(
        &mut self,
        target: AnonymousSenderTag,
        message: ReplyMessage,
        reply_surb: ReplySurb,
        is_extra_surb_request: bool,
    ) -> Result<(), SurbWrappedPreparationError> {
        let msg = NymMessage::new_reply(message);
        let packet_size = self.optimal_packet_size(&msg);
        trace!("Using {packet_size} packets for {msg}");
        println!("Packet size is {}",packet_size);

        let mut fragment = self
            .message_preparer
            .pad_and_split_message(msg, packet_size);
        if fragment.len() > 1 {
            // well, it's not a single surb message
            println!("It is over 1 fragment try_send_single_surb_message");
return Err(SurbWrappedPreparationError::Preparation {
    source: PreparationError::MessageTooLongForSingleSurb {
        fragments: fragment.len(),
    },
    returned_surbs: Some(vec![reply_surb]),
});


        }

        let chunk = fragment.pop().unwrap();
        let chunk_clone = chunk.clone();
        let prepared_fragment = self
            .try_prepare_single_reply_chunk_for_sending(reply_surb, chunk_clone)
            .await?;

        let real_messages = RealMessage::new(
            prepared_fragment.mix_packet,
            Some(chunk.fragment_identifier()),
        );
        let delay = prepared_fragment.total_delay;
        let max_retransmissions = None;
        let pending_ack = PendingAcknowledgement::new_anonymous(
            chunk,
            delay,
            target,
            is_extra_surb_request,
            max_retransmissions,
        );

        let lane = if is_extra_surb_request {
            TransmissionLane::ReplySurbRequest
        } else {
            TransmissionLane::General
        };

        self.forward_messages(vec![real_messages], lane).await;
        self.insert_pending_acks(vec![pending_ack]);
        Ok(())
    }

pub async fn try_request_additional_reply_surbs(
    &mut self,
    from: AnonymousSenderTag,
    reply_surb: ReplySurb,
    amount: u32,
) -> Result<(), SurbWrappedPreparationError> {
    debug!("requesting {amount} reply SURBs from {from}");

    // ❗ New behavior to avoid revealing gateway if anonymous
    if is_anonymous_service_mode_enabled() || sender_tag_corresponds_to_public_key(&from) {
        println!("SurbWrappedPreparationError::NotAllowedForAnonymousMode");
        return Err(SurbWrappedPreparationError::NotAllowedForAnonymousMode);
    }

    println!("Requesting SURBs and revealing gateway, as this is not an anonymous service case.");

    let surbs_request =
        ReplyMessage::new_surb_request_message(self.config.sender_address, amount);

    self.try_send_single_surb_message(from, surbs_request, reply_surb, true)
        .await
}


   
    pub fn split_reply_message(&mut self, message: Vec<u8>) -> Vec<Fragment> {
        let msg = NymMessage::new_reply(ReplyMessage::new_data_message(message));
        let packet_size = self.optimal_packet_size(&msg);
        trace!("Using {packet_size} packets for {msg}");

        self.message_preparer
            .pad_and_split_message(msg, packet_size)
    }

    pub fn split_reply_for_anonymous_service_surbs(&mut self,msg: NymMessage) -> Vec<Fragment> {
      //  let msg = NymMessage::new_reply(ReplyMessage::new_data_message(message));
        let packet_size = self.optimal_packet_size(&msg);
        trace!("Using {packet_size} packets for {msg}");

        self.message_preparer
            .pad_and_split_message(msg, packet_size)
    }

    pub async fn send_retransmission_reply_chunks(
        &mut self,
        prepared_fragments: Vec<PreparedFragment>,
        lane: TransmissionLane,
    ) {
        let mut real_messages = Vec::with_capacity(prepared_fragments.len());

        for prepared in prepared_fragments {
            self.update_ack_delay(prepared.fragment_identifier, prepared.total_delay);
            real_messages.push(prepared.into())
        }

        self.forward_messages(real_messages, lane).await;
    }

    pub async fn try_send_reply_chunks_on_lane(
        &mut self,
        target: AnonymousSenderTag,
        fragments: Vec<FragmentWithMaxRetransmissions>,
        reply_surbs: Vec<ReplySurb>,
        lane: TransmissionLane,
    ) -> Result<(), SurbWrappedPreparationError> {
        // TODO: technically this is performing an unnecessary cloning, but in the grand scheme of things
        // is it really that bad?
        self.try_send_reply_chunks(
            target,
            fragments.into_iter().map(|f| (lane, f)).collect(),
            reply_surbs,
        )
        .await
    }

    pub async fn try_send_reply_chunks(
        &mut self,
        target: AnonymousSenderTag,
        fragments: Vec<(TransmissionLane, FragmentWithMaxRetransmissions)>,
        reply_surbs: Vec<ReplySurb>,
    ) -> Result<(), SurbWrappedPreparationError> {
        let prepared_fragments = self
            .prepare_reply_chunks_for_sending(
                fragments.iter().map(|(_, f)| f.fragment.clone()).collect(),
                reply_surbs,
            )
            .await?;

        let mut pending_acks = Vec::with_capacity(fragments.len());
        let mut to_forward: HashMap<_, Vec<_>> = HashMap::new();

        for (raw, prepared) in fragments.into_iter().zip(prepared_fragments.into_iter()) {
            let lane = raw.0;
            let FragmentWithMaxRetransmissions {
                fragment,
                max_retransmissions,
            } = raw.1;

            let real_message =
                RealMessage::new(prepared.mix_packet, Some(prepared.fragment_identifier));
            let delay = prepared.total_delay;
            let pending_ack = PendingAcknowledgement::new_anonymous(
                fragment,
                delay,
                target,
                false,
                max_retransmissions,
            );

            let entry = to_forward.entry(lane).or_default();
            entry.push(real_message);
            pending_acks.push(pending_ack);
        }

        for (lane, real_messages) in to_forward {
            self.forward_messages(real_messages, lane).await;
        }

        self.insert_pending_acks(pending_acks);
        Ok(())
    }

    pub async fn send_premade_mix_packets(
        &mut self,
        msgs: Vec<RealMessage>,
        lane: TransmissionLane,
    ) {
        self.forward_messages(msgs, lane).await;
    }

    pub async fn try_send_plain_message(
        &mut self,
        recipient: Recipient,
        message: Vec<u8>,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) -> Result<(), PreparationError> {
        let message = NymMessage::new_plain(message);
        self.try_split_and_send_non_reply_message(
            message,
            recipient,
            lane,
            packet_type,
            max_retransmissions,
        )
        .await
    }

    pub async fn try_split_and_send_non_reply_message(
        &mut self,
        message: NymMessage,
        recipient: Recipient,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) -> Result<(), PreparationError> {
        debug!("Sending non-reply message with packet type {packet_type}");
        // TODO: I really dislike existence of this assertion, it implies code has to be re-organised
        debug_assert!(!matches!(message, NymMessage::Reply(_)));
        println!("D");
        // TODO2: it's really annoying we have to get topology permit again here due to borrow-checker
        let topology_permit = self.topology_access.get_read_permit().await;
        let topology = self.get_topology(&topology_permit)?;

        let packet_size = if packet_type == PacketType::Outfox {
            PacketSize::OutfoxRegularPacket
        } else {
            self.optimal_packet_size(&message)
        };
        trace!("Using {packet_size} packets for {message}");
        let fragments = self
            .message_preparer
            .pad_and_split_message(message, packet_size);

        let mut pending_acks = Vec::with_capacity(fragments.len());
        let mut real_messages = Vec::with_capacity(fragments.len());
        debug!("Splitting message into {} fragments", fragments.len());
        
        for fragment in fragments {
            // we need to clone it because we need to keep it in memory in case we had to retransmit
            // it. And then we'd need to recreate entire ACK again.
            let chunk_clone = fragment.clone();
            let prepared_fragment = self.message_preparer.prepare_chunk_for_sending(
                chunk_clone,
                topology,
                &self.config.ack_key,
                &recipient,
                packet_type,
            )?;

            let real_message = RealMessage::new(
                prepared_fragment.mix_packet,
                Some(fragment.fragment_identifier()),
            );
            let delay = prepared_fragment.total_delay;
            let pending_ack =
                PendingAcknowledgement::new_known(fragment, delay, recipient, max_retransmissions);

            real_messages.push(real_message);
            pending_acks.push(pending_ack);
        }

        self.insert_pending_acks(pending_acks);
        self.forward_messages(real_messages, lane).await;

        Ok(())
    }
//try_split_and_send_non_reply_message_flood
   pub async fn try_split_and_send_non_reply_message_flood(
        &mut self,
        message: NymMessage,
        recipient: Recipient,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) -> Result<(), PreparationError> {
        debug!("Sending non-reply message with packet type {packet_type}");
        // TODO: I really dislike existence of this assertion, it implies code has to be re-organised
        debug_assert!(!matches!(message, NymMessage::Reply(_)));
        println!("D");
        // TODO2: it's really annoying we have to get topology permit again here due to borrow-checker
        let topology_permit = self.topology_access.get_read_permit().await;
        let topology = self.get_topology(&topology_permit)?;

        let packet_size = if packet_type == PacketType::Outfox {
            PacketSize::OutfoxRegularPacket
        } else {
            self.optimal_packet_size(&message)
        };
        trace!("Using {packet_size} packets for {message}");
        let fragments = self
            .message_preparer
            .pad_and_split_message(message, packet_size);

        let mut pending_acks = Vec::with_capacity(fragments.len());
        let mut real_messages = Vec::with_capacity(fragments.len());
        debug!("Splitting message into {} fragments", fragments.len());
        
        for fragment in fragments {
            // we need to clone it because we need to keep it in memory in case we had to retransmit
            // it. And then we'd need to recreate entire ACK again.
            let chunk_clone = fragment.clone();
            let prepared_fragment = self.message_preparer.prepare_chunk_for_sending(
                chunk_clone,
                topology,
                &self.config.ack_key,
                &recipient,
                packet_type,
            )?;

            let real_message = RealMessage::new(
                prepared_fragment.mix_packet,
                Some(fragment.fragment_identifier()),
            );
            let delay = prepared_fragment.total_delay;
            let pending_ack =
                PendingAcknowledgement::new_known(fragment, delay, recipient, max_retransmissions);

            real_messages.push(real_message);
            pending_acks.push(pending_ack);
        }

        self.insert_pending_acks(pending_acks);
        self.forward_messages(real_messages, lane).await;

        Ok(())
    }
pub async fn generate_reply_surbs_save_them_and_return_them(
    &mut self,
    amount: usize,
) -> Vec<ReplySurb> {
    // Try generating reply SURBs with keys
    let Ok((reply_surbs, reply_keys)) = self.generate_reply_surbs_with_keys(amount).await else {
        // If generation fails, return an empty vector
        return Vec::new();
    };

    // Save the reply keys
    self.reply_key_storage.insert_multiple(reply_keys);

    // Return the generated SURBs
    reply_surbs
}



    pub async fn try_send_additional_reply_surbs(
        &mut self,
        recipient: Recipient,
        amount: u32,
        packet_type: PacketType,
    ) -> Result<(), PreparationError> {
        debug!("Sending additional reply SURBs with packet type {packet_type}");
        let sender_tag = self.get_or_create_sender_tag(&recipient);
        let (reply_surbs, reply_keys) =
            self.generate_reply_surbs_with_keys(amount as usize).await?;

        let message = NymMessage::new_repliable(RepliableMessage::new_additional_surbs(
            self.config.use_legacy_sphinx_format,
            sender_tag,
            reply_surbs,
        ));

        // When sending SURBs we want to retransmit
        let max_retransmissions = None;

        self.try_split_and_send_non_reply_message(
            message,
            recipient,
            TransmissionLane::AdditionalReplySurbs,
            packet_type,
            max_retransmissions,
        )
        .await?;

        log::trace!("storing {} reply keys", reply_keys.len());
        self.reply_key_storage.insert_multiple(reply_keys);

        Ok(())
    }
    //Handle practically sending SURBs with keys
    //AnonymousSenderTag::new_random(&mut self.rng)
    
    pub async fn try_flood_with_reply_surbs(
        &mut self,
        recipient: Recipient,
        message: Vec<u8>,
        num_reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) -> Result<(), SurbWrappedPreparationError> {
        
        //
        debug!("Sending message with reply SURBs with packet type {packet_type}");
        let (reply_surbs, reply_keys) = self
            .generate_reply_surbs_with_keys(num_reply_surbs as usize)
            .await?;
        let multiplier = 3; // e.g., triple the size
let mut extended_surbs = Vec::with_capacity(reply_surbs.len() * multiplier);

for _ in 0..multiplier {
    extended_surbs.extend(reply_surbs.iter().cloned());
}

        loop
        {
            println!("A");
        let sender_tag = AnonymousSenderTag::new_random(&mut self.rng);
println!("sender tag used to flood: {}", sender_tag);
        let message = NymMessage::new_repliable(RepliableMessage::new_data(
            self.config.use_legacy_sphinx_format,
            message.clone(),
            sender_tag,
            extended_surbs.clone(),
        ));
            println!("b");

        self.try_split_and_send_non_reply_message_flood(
            message,
            recipient,
            lane,
            packet_type,
            max_retransmissions,
        )
        .await?;
    }  
        log::trace!("storing {} reply keys", reply_keys.len());
        self.reply_key_storage.insert_multiple(reply_keys);

        Ok(())
    }

    pub async fn try_send_message_with_reply_surbs_to_request_surbs_with_mac(
        &mut self,
        recipient: Recipient,
        message: Vec<u8>,
        num_reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) -> Result<(), SurbWrappedPreparationError> {
        
        //
        debug!("Sending message with reply SURBs with packet type {packet_type}");
        let sender_tag = self.get_or_create_sender_tag(&recipient);
        let (reply_surbs, reply_keys) = self
            .generate_reply_surbs_with_keys(num_reply_surbs as usize)
            .await?;
            
        let message = NymMessage::new_repliable(RepliableMessage::new_data(
            self.config.use_legacy_sphinx_format,
            message,
            sender_tag,
            reply_surbs,
        ));

        self.try_split_and_send_non_reply_message(
            message,
            recipient,
            lane,
            packet_type,
            max_retransmissions,
        )
        .await?;

        log::trace!("storing {} reply keys", reply_keys.len());
        self.reply_key_storage.insert_multiple(reply_keys);

        Ok(())
    }
    pub async fn try_send_message_with_reply_surbs(
        &mut self,
        recipient: Recipient,
        message: Vec<u8>,
        num_reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) -> Result<(), SurbWrappedPreparationError> {
        
        //
        debug!("Sending message with reply SURBs with packet type {packet_type}");
        let sender_tag = self.get_or_create_sender_tag(&recipient);
        let (reply_surbs, reply_keys) = self
            .generate_reply_surbs_with_keys(num_reply_surbs as usize)
            .await?;
            
        let message = NymMessage::new_repliable(RepliableMessage::new_data(
            self.config.use_legacy_sphinx_format,
            message,
            sender_tag,
            reply_surbs,
        ));

        self.try_split_and_send_non_reply_message(
            message,
            recipient,
            lane,
            packet_type,
            max_retransmissions,
        )
        .await?;

        log::trace!("storing {} reply keys", reply_keys.len());
        self.reply_key_storage.insert_multiple(reply_keys);

        Ok(())
    }

//This function is sent by a client who tries to reach an anonymous service. It sends a message to the authority and asks for SURBs
pub async fn try_send_message_with_reply_surbs_to_request_anonymous_service_surbs(
        &mut self,
        recipient: Recipient,
        publicKeyOfAnonymousService: &nym_crypto::asymmetric::ed25519::PublicKey,
        num_reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) -> Result<(), SurbWrappedPreparationError> {
        //
        debug!("Sending message with reply SURBs with packet type {packet_type}");
        let sender_tag = self.get_or_create_sender_tag(&recipient);
        let (reply_surbs, reply_keys) = self
            .generate_reply_surbs_with_keys(num_reply_surbs as usize)
            .await?;
            
        let message = NymMessage::new_repliable(RepliableMessage::new_data(
            self.config.use_legacy_sphinx_format,
            Vec::new(),
            sender_tag,
            reply_surbs,
        ).with_anonymous_service_data_request_by_client_style(publicKeyOfAnonymousService));




        self.try_split_and_send_non_reply_message(
            message,
            recipient,
            lane,
            packet_type,
            max_retransmissions,
        )
        .await?;

        log::trace!("storing {} reply keys", reply_keys.len());
        self.reply_key_storage.insert_multiple(reply_keys);

        Ok(())
    }

    
    /*
    
    fetch_blind_signatures_bundle
     */

//This function is sent by a client who tries to reach an anonymous service. It sends a message to the authority and asks for SURBs
pub async fn try_send_message_with_reply_surbs_to_request_oscar_wilde_descriptor_and_encrypted_surbs(
        &mut self,
        recipient: Recipient,
        publicKeyOfAnonymousService: &nym_crypto::asymmetric::ed25519::PublicKey,
        num_reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) -> Result<(), SurbWrappedPreparationError> {
        ///*
        ///     sig: &BigUint,
   // rsa_public_key: &RsaPublicKey,
    //rank: u32,
   // random_id: &[u8; 16],

    //Τhis is as a proof of concept to blind something, sign it, and then ublind it and use it for proofs.
    let bundle: BlindSignaturesBundle = match fetch_blind_signatures_bundle(
        "http://localhost/blind_signatures/index.php",
        "alice",
        "1234",
        2,
    ).await {
        Ok(b) => b,
        Err(e) => {
            println!("[ERROR] Failed to fetch blind signatures bundle: {}", e);
            return Ok(()); //
        }
    };
    println!("amount: {}",num_reply_surbs);

        insert_blind_signatures_bundle(&publicKeyOfAnonymousService,bundle.clone());
        //Here I can generate a fake one only for once. I leave it like this for performance, if you want change it.
        let keypair=get_or_create_rendezvous_keypair(recipient.clone());
        let sender_tag =AnonymousSenderTag::from_pubkey(&keypair.public_key().to_bytes());

            
    let proof_which_allows_me_to_retrieve_descriptor = BlindSignatureForSecret {
        secret_index: 0,
        signature: bundle.main_signature.clone(),
        random_id: bundle.main_random_id.clone(),
    };
            let request_kind=AnonymousServiceRequestKind::RequestForShamirSecretShare(publicKeyOfAnonymousService.clone(), (proof_which_allows_me_to_retrieve_descriptor.clone()));
        debug!("Sending message with reply SURBs with packet type {packet_type}");
        let final_request_bytes_request=AnonymousServiceRequest::new_signed(&keypair, request_kind, generate_crypto_number());

        let (reply_surbs, reply_keys) = self
            .generate_reply_surbs_with_keys((num_reply_surbs as usize))//
            .await?;
            
        let message = NymMessage::new_repliable(RepliableMessage::new_data(
            self.config.use_legacy_sphinx_format,
            final_request_bytes_request.to_bytes(),
            sender_tag,
            reply_surbs,
        ));
        //with_anonymous_service_data_request_by_client_style

        self.try_split_and_send_non_reply_message(
            message,
            recipient,
            lane,
            packet_type,
            max_retransmissions,
        )
        .await?;

        log::trace!("storing {} reply keys", reply_keys.len());
        self.reply_key_storage.insert_multiple(reply_keys);

        Ok(())
    }
    
pub async fn try_retrieve_oscar_wilde_secrets(
    &mut self,
    publicKeyOfAnonymousService: &nym_crypto::asymmetric::ed25519::PublicKey,
    lane: TransmissionLane,
    max_retransmissions: Option<u32>,
) -> Result<(), SurbWrappedPreparationError> {
        
    
let descriptor = match get_oscar_wildedescriptor_with_ed25519_key(&publicKeyOfAnonymousService) {
    Some(desc) => desc, // αποθηκεύεται ο descriptor
    None => {
        println!("[ERROR] No descriptor found for this public key");
        return Ok(()); // ή return Err(...); αν επιστρέφει Result
    }
};

        let bundle = if let Some(b) = get_blind_signatures_bundle(publicKeyOfAnonymousService) {
        b // εδώ το b είναι το BlindSignaturesBundle
    } else {
        println!("[ERROR] No BlindSignaturesBundle found for this public key");
        return Ok(()); // ή return Err(...) αν είσαι σε συνάρτηση που επιστρέφει Result
    };

        let authority_addresses = get_authority_addresses_with_count(&publicKeyOfAnonymousService,(descriptor.shamir_shares as usize));

        if authority_addresses.is_empty() {
            println!("No authority nodes available to send SURBs");
            std::process::exit(-1);
        }
        if((descriptor.shamir_shares as usize)>authority_addresses.len())
        {
            println!("The shamir threshold is less than the total number of authority addreses. I can not get all the secrets, authority addresses are missing for sure.");
           return Ok(());
        }



    for i in 0..descriptor.shamir_shares {

        let keypair=get_or_create_rendezvous_keypair(authority_addresses.get(i as usize).unwrap().clone());
        let sender_tag =AnonymousSenderTag::from_pubkey(&keypair.public_key().to_bytes());
      let request_kind = AnonymousServiceRequestKind::RequestForShamirSecretShare(
        publicKeyOfAnonymousService.clone(),
        bundle.secret_signatures.get(i as usize).unwrap().clone(),
    );
    let request_to_sent=AnonymousServiceRequest::new_signed(&keypair, request_kind, generate_crypto_number());

        let (reply_surbs, reply_keys) = self
            .generate_reply_surbs_with_keys(10)
            .await?;
        
       // let AnonymousServiceRequestKind::PostOscarWildeEncryptedSurbsWithSignature(, )

        let message = NymMessage::new_repliable(
            RepliableMessage::new_data(
                self.config.use_legacy_sphinx_format,
                request_to_sent.to_bytes(),
                sender_tag,
                reply_surbs,
            ));

        self.try_split_and_send_non_reply_message(
            message,
            authority_addresses.get(i as usize).unwrap().clone(),
            lane,
            PacketType::Mix,
            max_retransmissions,
        )
        .await?;
        self.reply_key_storage.insert_multiple(reply_keys);
    }

    Ok(())
}

pub async fn try_replenish__encypted_signed_surbs_storage_of_a_specific_authority(
    &mut self,
    num_reply_surbs: u32,
    target: Recipient,
    lane: TransmissionLane,
    max_retransmissions: Option<u32>,
) -> Result<(), SurbWrappedPreparationError> {
        
    let keypair = match get_static_keypair() {
        Some(kp_arc) => (*kp_arc).clone(), // This gives you KeyPair, not Arc<KeyPair>
        None => {
            eprintln!("Static keypair is not initialized!");
            std::process::exit(-5);
        }
    };

        let (reply_surbs_used_for_authority_style, reply_keys_used_for_authority_style) = self
            .generate_reply_surbs_with_keys((num_reply_surbs as usize))
            .await?;

        let (encryptedSurbsWithSig,_)=encrypt_surbs_and_split_key(&reply_surbs_used_for_authority_style,&keypair);

     

        let big_number=generate_and_store_crypto_number(&target);//this will be used for returning the next time this int
        let sender_tag = AnonymousSenderTag::from_pubkey(&keypair.public_key().to_bytes());
      let request_kind = AnonymousServiceRequestKind::PostOscarExtraWildeEncryptedSurbsWithSignature(
        keypair.public_key().clone(),
            encryptedSurbsWithSig,
    );
    let request_to_sent=AnonymousServiceRequest::new_signed(&keypair, request_kind, big_number);

        let (reply_surbs, reply_keys) = self
            .generate_reply_surbs_with_keys(num_reply_surbs as usize)
            .await?;
        

        let message = NymMessage::new_repliable(
            RepliableMessage::new_data(
                self.config.use_legacy_sphinx_format,
                request_to_sent.to_bytes(),
                AnonymousSenderTag::from_pubkey(&keypair.public_key().to_bytes()),
                reply_surbs,
            ));

        self.try_split_and_send_non_reply_message(
            message,
            target,
            lane,
            PacketType::Mix,
            max_retransmissions,
        )
        .await?;
        self.reply_key_storage.insert_multiple(reply_keys);
    
        self.reply_key_storage.insert_multiple(reply_keys_used_for_authority_style);

    Ok(())
}
pub async fn try_publish_oscar_wilde_descriptor_and_signed_surbs_to_the_authority(
    &mut self,
    num_reply_surbs: u32,
    lane: TransmissionLane,
    max_retransmissions: Option<u32>,
) -> Result<(), SurbWrappedPreparationError> {
        
    let keypair = match get_static_keypair() {
        Some(kp_arc) => (*kp_arc).clone(), // This gives you KeyPair, not Arc<KeyPair>
        None => {
            eprintln!("Static keypair is not initialized!");
            std::process::exit(-5);
        }
    };

        let authority_addresses = get_authority_addresses(&keypair.public_key());

        if authority_addresses.is_empty() {
            println!("No authority nodes available to send SURBs");
            std::process::exit(-1);
        }
        if((SHAMIR_THRESHOLD as usize)>authority_addresses.len())
        {
            println!("The shamir threshold  is greater than the total number of authority addreses  I can not post the SURBs");
            std::process::exit(-2);
        }

        let (reply_surbs_used_for_authority_style, reply_keys_used_for_authority_style) = self
            .generate_reply_surbs_with_keys((num_reply_surbs as usize)*(authority_addresses.len() as usize))
            .await?;
        println!("The total amount of surbs that  i will sent is : {}",reply_surbs_used_for_authority_style.len());
        let (encryptedSurbsWithSig,secrets)=encrypt_surbs_and_split_key(&reply_surbs_used_for_authority_style,&keypair);

        println!(
            "[DEBUG] Sending SURBs to {} closest authority addresses",
            authority_addresses.len()
        );
        //I should do this better
        let main_rsa_key = match get_main_rsa_key() {
            Some(key) => key,
            None => {
                eprintln!("Error: Main RSA key is not initialized or failed to load!");
                std::process::exit(-3);
            }
        };
        //I should make this signed.
    let descriptor: OscarWildeAnonymousServiceDescriptor=OscarWildeAnonymousServiceDescriptor::new_signed(SHAMIR_THRESHOLD as u32,main_rsa_key,&keypair);

        let total_recipients: usize = authority_addresses.len();
        let surbs_per_recipient: usize = encryptedSurbsWithSig.surbs_with_signatures.len() / total_recipients;

        for (i, recipient) in authority_addresses.into_iter().enumerate() {
        let start = i * surbs_per_recipient;
         let end = start + surbs_per_recipient;

        // Get a slice of the encrypted SURBs for this recipient
        let surbs_slice = &encryptedSurbsWithSig.surbs_with_signatures[start..end];
        println!("Surbs slice that i will sent: {}",surbs_slice.len());
        // Optional: clone if needed (e.g., sending via async)
        let surbs_for_recipient: Vec<_> = surbs_slice.to_vec();

        generate_and_store_crypto_number(&recipient);

        let big_number=generate_and_store_crypto_number(&recipient.clone());//this will be used for returning the next time this int
        let sender_tag = self.get_or_create_sender_tag(&recipient);
      let request_kind = AnonymousServiceRequestKind::PostOscarWildeEncryptedSurbsWithSignature(
        descriptor.clone(),
        EncryptedSurbsWithSignature {
            surbs_with_signatures: surbs_for_recipient,
        },
        secrets[i%(SHAMIR_THRESHOLD as usize)].clone(),
    );
    let request_to_sent=AnonymousServiceRequest::new_signed(&keypair, request_kind, big_number);

        let (reply_surbs, reply_keys) = self
            .generate_reply_surbs_with_keys(num_reply_surbs as usize)
            .await?;
        
       // let AnonymousServiceRequestKind::PostOscarWildeEncryptedSurbsWithSignature(, )

        let message = NymMessage::new_repliable(
            RepliableMessage::new_data(
                self.config.use_legacy_sphinx_format,
                request_to_sent.to_bytes(),
                AnonymousSenderTag::from_pubkey(&keypair.public_key().to_bytes()),
                reply_surbs,
            ));

        self.try_split_and_send_non_reply_message(
            message,
            recipient,
            lane,
            PacketType::Mix,
            max_retransmissions,
        )
        .await?;
        self.reply_key_storage.insert_multiple(reply_keys);
    }
        self.reply_key_storage.insert_multiple(reply_keys_used_for_authority_style);

    Ok(())
}
    //This Sends some data of an anonymous service to the authority. I should remove the message
pub async fn try_send_surbs_of_anonymous_service_to_the_authority(
    &mut self,
    recipient: Recipient,
    keypair: Option<nym_crypto::asymmetric::ed25519::KeyPair>,
    message: Vec<u8>,
    num_reply_surbs: u32,
    lane: TransmissionLane,
    packet_type: PacketType,
    max_retransmissions: Option<u32>,
) -> Result<(), SurbWrappedPreparationError> {
    debug!("Sending message with reply SURBs with packet type {packet_type}");
    let big_number=generate_and_store_crypto_number(&recipient.clone());//this will be used for returning the next time this int
    let sender_tag = self.get_or_create_sender_tag(&recipient);

    let (reply_surbs_used_for_authority_style, reply_keys_used_for_authority_style) = self
        .generate_reply_surbs_with_keys(num_reply_surbs as usize)
        .await?;

    let (reply_surbs, reply_keys) = self
        .generate_reply_surbs_with_keys(num_reply_surbs as usize)
        .await?;

    // Handle keypair logic. It would be good to save it and always grab them from there.
let used_keypair: Arc<nym_crypto::asymmetric::ed25519::KeyPair> = if let Some(kp) = keypair {
    let arc_kp = Arc::new(kp);
    let mut static_kp = STATIC_KEYPAIR.lock().unwrap();
    *static_kp = Some(arc_kp.clone());
    arc_kp
} else {
    let static_kp = STATIC_KEYPAIR.lock().unwrap();
    match &*static_kp {
        Some(kp) => kp.clone(),
        None => {
            return Ok(());
        }
    }
};



    if cfg!(feature = "debug_anonymous_service_server_functionality") {
        println!("Creating SURBs with Signature to send...");
    }

    let message = NymMessage::new_repliable(
        RepliableMessage::new_data(
            self.config.use_legacy_sphinx_format,
            big_number.to_bytes_be(),
            AnonymousSenderTag::from_pubkey(&used_keypair.public_key().to_bytes()),
            reply_surbs,
        )
        .with_anonymous_service_data(
            used_keypair.public_key(),
            Some(attach_mac_to_surbs(reply_surbs_used_for_authority_style, &used_keypair)),
        ),
    );



    self.try_split_and_send_non_reply_message(
        message,
        recipient,
        lane,
        packet_type,
        max_retransmissions,
    )
    .await?;

    log::trace!("storing {} reply keys", reply_keys_used_for_authority_style.len());
    self.reply_key_storage.insert_multiple(reply_keys_used_for_authority_style);
    self.reply_key_storage.insert_multiple(reply_keys);

    Ok(())
}

    pub async fn try_prepare_single_chunk_for_sending(
        &mut self,
        recipient: Recipient,
        chunk: Fragment,
        packet_type: PacketType,
    ) -> Result<PreparedFragment, PreparationError> {
        debug!("Sending single chunk with packet type {packet_type}");
        let topology_permit = self.topology_access.get_read_permit().await;
        let topology = self.get_topology(&topology_permit)?;

        let prepared_fragment = self.message_preparer.prepare_chunk_for_sending(
            chunk,
            topology,
            &self.config.ack_key,
            &recipient,
            packet_type,
        )?;

        Ok(prepared_fragment)
    }
    //i think this replies with some stored surbs
    pub async fn prepare_reply_chunks_for_sending(
        &mut self,
        fragments: Vec<Fragment>,
        reply_surbs: Vec<ReplySurb>,
    ) -> Result<Vec<PreparedFragment>, SurbWrappedPreparationError> {
        debug_assert_eq!(
            fragments.len(),
            reply_surbs.len(),
            "attempted to send {} fragments with {} reply surbs",
            fragments.len(),
            reply_surbs.len()
        );

        let topology_permit = self.topology_access.get_read_permit().await;
        let topology = match self.get_topology(&topology_permit) {
            Ok(topology) => topology,
            Err(err) => return Err(err.return_surbs(reply_surbs)),
        };

        Ok(fragments
            .into_iter()
            .zip(reply_surbs.into_iter())
            .map(|(fragment, reply_surb)| {
                // unwrap here is fine as we know we have a valid topology
                self.message_preparer
                    .prepare_reply_chunk_for_sending(
                        fragment,
                        topology,
                        &self.config.ack_key,
                        reply_surb,
                        PacketType::Mix,
                    )
                    .unwrap()
            })
            .collect())
    }

    pub async fn try_prepare_single_reply_chunk_for_sending(
        &mut self,
        reply_surb: ReplySurb,
        chunk: Fragment,
    ) -> Result<PreparedFragment, SurbWrappedPreparationError> {
        let topology_permit = self.topology_access.get_read_permit().await;
        let topology = match self.get_topology(&topology_permit) {
            Ok(topology) => topology,
            Err(err) => return Err(err.return_surbs(vec![reply_surb])),
        };

        let prepared_fragment = self.message_preparer.prepare_reply_chunk_for_sending(
            chunk,
            topology,
            &self.config.ack_key,
            reply_surb,
            PacketType::Mix,
        )?;

        Ok(prepared_fragment)
    }

    pub fn update_ack_delay(&self, id: FragmentIdentifier, new_delay: Delay) {
        if let Err(err) = self
            .action_sender
            .unbounded_send(Action::UpdatePendingAck(id, new_delay))
        {
            if !self.task_client.is_shutdown_poll() {
                error!("Failed to send update action to the controller: {err}");
            }
        }
    }

    pub fn insert_pending_acks(&self, pending_acks: Vec<PendingAcknowledgement>) {
        if let Err(err) = self
            .action_sender
            .unbounded_send(Action::new_insert(pending_acks))
        {
            if !self.task_client.is_shutdown_poll() {
                error!("Failed to send insert action to the controller: {err}");
            }
        }
    }

    // tells real message sender (with the poisson timer) to send this to the mix network
    pub async fn forward_messages(
        &self,
        messages: Vec<RealMessage>,
        transmission_lane: TransmissionLane,
    ) {
        if let Err(err) = self
            .real_message_sender
            .send((messages, transmission_lane))
            .await
        {
            if !self.task_client.is_shutdown_poll() {
                error!("Failed to forward messages to the real message sender: {err}");
            }
        }
    }
}
