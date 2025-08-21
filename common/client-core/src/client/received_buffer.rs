// Copyright 2021 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: Apache-2.0

use crate::client::replies::{
    reply_controller::ReplyControllerSender, reply_storage::SentReplyKeys,
};
use crate::spawn_future;
use futures::channel::mpsc;
use futures::lock::Mutex;
use futures::StreamExt;
use log::*;
use nym_crypto::asymmetric::ed25519::PublicKey;
use nym_crypto::asymmetric::x25519;
use nym_task::connections::TransmissionLane;
use nym_crypto::Digest;
use nym_gateway_client::MixnetMessageReceiver;
use nym_sphinx::anonymous_replies::requests::{
    AnonymousSenderTag, RepliableMessage, RepliableMessageContent, RepliableMessageKind, ReplyMessage, ReplyMessageContent
};
use num_bigint::{BigUint, RandBigInt};

use crate::client::real_messages_control::message_handler::{get_client_role, ClientRole, MessageHandler,generate_crypto_number};
use crate::client::real_messages_control::message_handler::{AnonymousServiceRequest,AnonymousServiceRequestKind,get_bigint_for_key,insert_bigint_for_key,get_authority_keypair};
use nym_sphinx::anonymous_replies::{encryption_key::EncryptionKeyDigest, SurbEncryptionKey,AnonymousServiceImplementation_count,AnonymousServiceImplementation_extract,AnonymousServiceImplementation_put,SurbWithMac};
use nym_sphinx::message::{NymMessage, PlainMessage};
use nym_sphinx::params::ReplySurbKeyDigestAlgorithm;
use nym_sphinx::receiver::{MessageReceiver, MessageRecoveryError, ReconstructedMessage};
use nym_statistics_common::clients::{packet_statistics::PacketStatisticsEvent, ClientStatsSender};
use nym_task::TaskClient;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{
    collections::HashMap,
    sync::{Condvar, RwLock},
    thread,
};
use tokio::sync::Notify;
use std::sync::atomic::{Ordering};
use std::sync::atomic::AtomicBool;
use sha2::{Sha256};
use once_cell::sync::Lazy;




// The interval at which we check for stale buffers
const STALE_BUFFER_CHECK_INTERVAL: Duration = Duration::from_secs(10);

// Buffer Requests to say "hey, send any reconstructed messages to this channel"
// or to say "hey, I'm going offline, don't send anything more to me. Just buffer them instead"
pub type ReceivedBufferRequestSender = mpsc::UnboundedSender<ReceivedBufferMessage>;
pub type ReceivedBufferRequestReceiver = mpsc::UnboundedReceiver<ReceivedBufferMessage>;

// The channel set for the above
pub type ReconstructedMessagesSender = mpsc::UnboundedSender<Vec<ReconstructedMessage>>;
pub type ReconstructedMessagesReceiver = mpsc::UnboundedReceiver<Vec<ReconstructedMessage>>;

struct ReceivedMessagesBufferInner<R: MessageReceiver> {
    messages: Vec<ReconstructedMessage>,
    local_encryption_keypair: Arc<x25519::KeyPair>,

    // TODO: looking how it 'looks' here, perhaps `MessageReceiver` should be renamed to something
    // else instead.
    message_receiver: R,
    message_sender: Option<ReconstructedMessagesSender>,

    // TODO: this will get cleared upon re-running the client
    // but perhaps it should be changed to include timestamps of when the message was reconstructed
    // and every now and then remove ids older than X
    recently_reconstructed: HashSet<i32>,

    stats_tx: ClientStatsSender,

    // Periodically check for stale buffers to clean up
    last_stale_check: Instant,
}
pub fn return_surbs_of_anonymous_service()
{

}
//This function stores anonymous service surbs
pub fn process_and_store_anonymous_surbs_for_authority(
    mut msg: RepliableMessage, secret_number: BigUint,
) -> (RepliableMessage, String) {
    // Extract public key
    let Some(tag) = &msg.anonymous_service_tag else {
        let err = "400 Bad Request: No anonymous service tag present.".to_string();
        if cfg!(feature = "debug_requesting_authority_service") {
            println!("process_and_store_anonymous_surbs_for_authority: {err}");
        }
        return (msg, err);
    };
    println!("public key: {}", tag);
    
    // Extract SURBs with MAC
    let Some(surbs) = &msg.anonymous_service_surbs else {
        let err = "400 Bad Request: No anonymous service SURBs present.".to_string();
        if cfg!(feature = "debug_requesting_authority_service") {
            println!("process_and_store_anonymous_surbs_for_authority: {err}");
        }
        return (msg, err);
    };

    // Verify MACs
    for (i, surb_with_mac) in surbs.iter().enumerate() {
        let serialized = surb_with_mac.surb.to_bytes();

   //     if cfg!(feature = "debug_requesting_authority_service") {
    //        println!("Checking SURB {:?} with MAC {:?}", &serialized, &surb_with_mac.mac);
      //  }

        match tag.verify(&serialized, &surb_with_mac.mac) {
            Ok(_) => println!("Signature verification passed for SURB {}", i),
            Err(_) => {
                let err = format!("401 Unauthorized: Signature verification failed for SURB at index {}", i);
                println!("process_and_store_anonymous_surbs_for_authority: {err}");
                return (msg, err);
            }
        }
    }

    let tag_to_pass_in_parameters = match msg.anonymous_service_tag.clone().take() {
        Some(s) => s,
        None => {
            let err = "400 Bad Request: No anonymous service tag to store.".to_string();
            if cfg!(feature = "debug_requesting_authority_service") {
                println!("process_and_store_anonymous_surbs_for_authority: {err}");
            }
            return (msg, err);
        }
    };

    let surbs_with_mac = match msg.anonymous_service_surbs.take() {
        Some(s) => s,
        None => {
            let err = "400 Bad Request: No anonymous service SURBs to store.".to_string();
            if cfg!(feature = "debug_requesting_authority_service") {
                println!("process_and_store_anonymous_surbs_for_authority: {err}");
            }
            return (msg, err);
        }
    };

    if cfg!(feature = "debug_requesting_authority_service") {
        println!("All SURBs verified, inserting into anonymous SURB store...");
    }

    AnonymousServiceImplementation_put(tag_to_pass_in_parameters, surbs_with_mac);
    println!("Big number extracted {}",secret_number);
    insert_bigint_for_key(tag.clone(), secret_number);
    msg.anonymous_service_tag = None;
    msg.anonymous_service_surbs = None;

    let success = "200 OK: SURBs successfully verified and stored.".to_string();
    (msg, success)
}





impl<R: MessageReceiver> ReceivedMessagesBufferInner<R> {
    fn recover_from_fragment(
        &mut self,
        fragment_data: &[u8],
        fragment_data_size: usize,
    ) -> Option<NymMessage> {
        if nym_sphinx::cover::is_cover(fragment_data) {
            trace!("The message was a loop cover message! Skipping it");
                //    println!("covert");

            // NOTE: it's important to note that there is quite a bit of difference in size of
            // received and sent packets due to the sphinx layers being removed by the exit gateway
            // before it reaches the mixnet client.
            self.stats_tx
                .report(PacketStatisticsEvent::CoverPacketReceived(fragment_data_size).into());
            return None;
        }

        self.stats_tx
            .report(PacketStatisticsEvent::RealPacketReceived(fragment_data_size).into());

    let fragment = match self.message_receiver.recover_fragment(fragment_data) {
    Err(err) => {
        warn!("failed to recover fragment from raw data: {err}. The whole underlying message might be corrupted and unrecoverable!");
        return None;
    }
    Ok(frag) => {
     //   println!("kanoniko");
        frag
    },
    };
 //   println!("ekama reconstruct enan paketo");


        if self.recently_reconstructed.contains(&fragment.id()) {
            debug!("Received a chunk of already re-assembled message ({:?})! It probably got here because the ack got lost", fragment.id());
            return None;
        }

        // if we returned an error the underlying message is malformed in some way
        match self.message_receiver.insert_new_fragment(fragment) {
            Err(err) => match err {
                MessageRecoveryError::MalformedReconstructedMessage { source, used_sets } => {
                    error!("message reconstruction failed - {source}. Attempting to re-use the message sets...");
                    // TODO: should we really insert reconstructed sets? could this be abused for some attack?
                    for set_id in used_sets {
                        if !self.recently_reconstructed.insert(set_id) {
                            // or perhaps we should even panic at this point?
                            error!("Reconstructed another message containing already used set id!")
                        }
                    }
                    None
                }
                _ => {
                    error!("unexpected error occurred during message reconstruction: {err}");
                    None
                }
            },
            Ok(reconstruction_result) => match reconstruction_result {
                Some((reconstructed_message, used_sets)) => {
                    for set_id in used_sets {
                        if !self.recently_reconstructed.insert(set_id) {
                            // or perhaps we should even panic at this point?
                            error!("Reconstructed another message containing already used set id!")
                        }
                    }


                    
                    Some(reconstructed_message)
                }
                None => None,
            },
        }
    }

    fn process_received_reply(
        &mut self,
        reply_ciphertext: &mut [u8],
        reply_key: SurbEncryptionKey,
    ) -> Result<Option<NymMessage>, MessageRecoveryError> {
        let reply_ciphertext_size = reply_ciphertext.len();
        // note: this performs decryption IN PLACE without extra allocation
        self.message_receiver
            .recover_plaintext_from_reply(reply_ciphertext, reply_key)?;
        let fragment_data = reply_ciphertext;

        Ok(self.recover_from_fragment(fragment_data, reply_ciphertext_size))
    }

    fn process_received_regular_packet(&mut self, mut raw_fragment: Vec<u8>) -> Option<NymMessage> {
        let raw_fragment_size = raw_fragment.len();
        let fragment_data = match self.message_receiver.recover_plaintext_from_regular_packet(
            self.local_encryption_keypair.private_key(),
            &mut raw_fragment,
        ) {
            Err(err) => {
                warn!("failed to recover fragment data: {err}. The whole underlying message might be corrupted and unrecoverable!");
                return None;
            }
            Ok(frag_data) => frag_data,
        };

        self.recover_from_fragment(fragment_data, raw_fragment_size)
    }

    fn cleanup_stale_buffers(&mut self) {
        let now = Instant::now();
        if now - self.last_stale_check > STALE_BUFFER_CHECK_INTERVAL {
            self.last_stale_check = now;
            self.message_receiver
                .reconstructor()
                .cleanup_stale_buffers();
        }
    }
}

#[derive(Debug, Clone)]
// Note: you should NEVER create more than a single instance of this using 'new()'.
// You should always use .clone() to create additional instances
struct ReceivedMessagesBuffer<R: MessageReceiver> {
    inner: Arc<Mutex<ReceivedMessagesBufferInner<R>>>,
    reply_key_storage: SentReplyKeys,
    reply_controller_sender: ReplyControllerSender,
    task_client: TaskClient,
}

impl<R: MessageReceiver> ReceivedMessagesBuffer<R> {
    fn new(
        local_encryption_keypair: Arc<x25519::KeyPair>,
        reply_key_storage: SentReplyKeys,
        reply_controller_sender: ReplyControllerSender,
        stats_tx: ClientStatsSender,
        task_client: TaskClient,
    ) -> Self {
        ReceivedMessagesBuffer {
            inner: Arc::new(Mutex::new(ReceivedMessagesBufferInner {
                messages: Vec::new(),
                local_encryption_keypair,
                message_receiver: R::new(),
                message_sender: None,
                recently_reconstructed: HashSet::new(),
                stats_tx,
                last_stale_check: Instant::now(),
            })),
            reply_key_storage,
            reply_controller_sender,
            task_client,
        }
    }

    async fn disconnect_sender(&mut self) {
        let mut guard = self.inner.lock().await;
        if guard.message_sender.is_none() {
            // in theory we could just ignore it, but that situation should have never happened
            // in the first place, so this way we at least know we have an important bug to fix
            panic!("trying to disconnect non-existent sender!")
        }
        guard.message_sender = None;
    }

    async fn connect_sender(&mut self, sender: ReconstructedMessagesSender) {
        let mut guard = self.inner.lock().await;
        if guard.message_sender.is_some() {
            // in theory we could just ignore it, but that situation should have never happened
            // in the first place, so this way we at least know we have an important bug to fix
            panic!("trying overwrite an existing sender!")
        }

        // while we're at it, also empty the buffer if we happened to receive anything while
        // no sender was connected
        let stored_messages = std::mem::take(&mut guard.messages);
        if !stored_messages.is_empty() {
            if let Err(err) = sender.unbounded_send(stored_messages) {
                error!(
                    "The sender channel we just received is already invalidated - {:?}",
                    err
                );
                // put the values back to the buffer
                // the returned error has two fields: err: SendError and val: T,
                // where val is the value that was failed to get sent;
                // it's returned by the `into_inner` call
                guard.messages = err.into_inner();
                return;
            }
        }
        guard.message_sender = Some(sender);
    }


    fn handle_reconstructed_plain_messages(
        &mut self,
        msgs: Vec<PlainMessage>,
    ) -> Vec<ReconstructedMessage> {
        msgs.into_iter().map(Into::into).collect()
    }
pub fn verify_and_store_just_received_surbs_from_authority(
    &mut self,
    mut msg: RepliableMessage,
) -> RepliableMessage {
    //We extract the anonymous service public key
    let Some(tag) = &msg.anonymous_service_tag else {
        if cfg!(feature = "debug_requesting_authority_service") {
            println!("verify_and_store_just_received_surbs_from_authority: No anonymous service tag present.");
        }
        return msg;
    };
    println!("public key:{}", tag);
    //We extract the SURBs with MAC
    let Some(surbs) = &msg.anonymous_service_surbs else {
        if cfg!(feature = "debug_requesting_authority_service") {
            println!("verify_and_store_just_received_surbs_from_authority: No anonymous service SURBs present.");
        }
        return msg;
    };

    let mut verified_reply_surbs = Vec::new();
    //We verify them, that they were produced by the anonymous service
    for (i, surb_with_mac) in surbs.iter().enumerate() {
        let serialized = surb_with_mac.surb.to_bytes();
        if cfg!(feature = "debug_requesting_authority_service") {
            println!("verify_and_store_just_received_surbs_from_authority: Checking surb {:?}", &serialized);
            println!("verify_and_store_just_received_surbs_from_authority: for Signature {:?}", &surb_with_mac.mac);
        }

        match tag.verify(&serialized, &surb_with_mac.mac) {
            Ok(_) => {
                println!("verify_and_store_just_received_surbs_from_authority: Signature verification passed for SURB {}", i);
                verified_reply_surbs.push(surb_with_mac.surb.clone()); // <- clone needed here
            },
            Err(_) => {
                println!("verify_and_store_just_received_surbs_from_authority: Signature verification failed for SURB at index {}", i);
                return msg;
            }
        }
    }

    if cfg!(feature = "debug_requesting_authority_service") {
        println!("verify_and_store_just_received_surbs_from_authority: All SURBs verified, inserting into SURB store...");
    }

    let from_surb_request = false; // or determine this based on your logic
    //We save them in our datastructure with SURBs, and we generate anonymous service tag based on this public key. Also the anonymous service uses this public key as  its anonymous service tag everywhere
    //So the logic of the anonymous service should use signed logic in order to overcome the case where someone sends fake SURBs to someone who knows its address and knows surely that communicates with a specific anonymous service
    let anonymousServiceTag=AnonymousSenderTag::from_pubkey(&tag.to_bytes()); //tag
    //Here we store them
    if let Err(err) = self.reply_controller_sender.send_additional_surbs(
        anonymousServiceTag,
        verified_reply_surbs,
        from_surb_request,
    ) {
        if !self.task_client.is_shutdown_poll() {
            error!("{err}");
        }
    }
        


    msg.anonymous_service_tag = None;
    msg.anonymous_service_surbs = None;
    msg
}

    //ara edw perneis ta repliable ,messages, ta kaneis reconstruct
    //
    fn handle_reconstructed_repliable_messages(
        &mut self,
        msgs: Vec<RepliableMessage>,
    ) -> Vec<ReconstructedMessage> {
        //Here i could put a logic where it checks if is authority node or not and then process or store MAC.
        let mut reconstructed = Vec::new();
        for mut msg in msgs {
            //Here we should put a list to save the list of surbs that were requested
            //Here, I have to put an if statement to check if is an authroity.
            //This if statement handles the case where an anonymous service posts SURBs to the authority. So the authority reads the surbs, verfies them and stores them in a data structure
            if(matches!(msg.kind,RepliableMessageKind::ForAuthority))
            {
                if !matches!(get_client_role(), ClientRole::Authority) {
                    println!("We are not authority, so we do not save surbs for AS. Rejecting packet with tag ForAuthority");
                    continue;
                }
              if cfg!(feature = "debug_requesting_authority_service") 
             {
                println!("handle_reconstructed_repliable_messages: A packet for authority was received. This means that we have received some surbs.");
                }                //We save the SURBs in order to send a reply about how the request was handled

                 if let RepliableMessageContent::Data(ref content) = msg.content {
                    let reply_surbs = content.reply_surbs.clone();
                    let secret_number = BigUint::from_bytes_be(&content.message);
                    println!("✅ Extracted {} reply SURBs", reply_surbs.len());
                    //I should make send_additional surbs to be saved only if the mac verification passes!!!!! someone could make an attack here
            if let Err(err) = self.reply_controller_sender.send_additional_surbs(
                msg.sender_tag,
                reply_surbs,
                false,//to check it
            ) {
                if !self.task_client.is_shutdown_poll() {
                    error!("{err}");
                }
            }
                   let (new_msg,status) = process_and_store_anonymous_surbs_for_authority(msg,secret_number.clone());
                    msg=new_msg;
                 if let Some(my_key_pair) = get_authority_keypair() {
    let posting_status_kind = AnonymousServiceRequestKind::PostingSurbsStatus {
        success: status.as_bytes().to_vec(),
        nonce: secret_number.clone(),
    };

    let response_request = AnonymousServiceRequest::new_signed(
        &my_key_pair,              // pass reference to cloned keypair
        posting_status_kind,
        generate_crypto_number(),  // Use same nonce as stored/processed if required
    );
    
    if let Err(err) = self
            .reply_controller_sender
            .send_reply(msg.sender_tag,response_request.to_bytes(), TransmissionLane::General,None)
        {
            if !self.task_client.is_shutdown_poll() {
                error!("{err}");
            }
        }

    // TODO: Send `response_request` using your send/reply mechanism
} else {
    println!("[WARN] Authority keypair not initialized, cannot sign PostingSurbsStatus");
}


            }

         
    
            continue;
            //na valo ack. Episis na do an ginete na to valo mesa se SQLite
            }   
            else if(matches!(msg.kind,RepliableMessageKind::ForAnonymousService))//Here  the authority returns surbs with mac
            {            
                if !matches!(get_client_role(), ClientRole::Authority) {
                    println!("We are not authority, so we do not return surbs.");
                    continue;
                }
                 if let RepliableMessageContent::Data(ref content) = msg.content {
                    let reply_surbs = content.reply_surbs.clone();
            if let Err(err) = self.reply_controller_sender.send_additional_surbs(
                msg.sender_tag,
                reply_surbs,
                false,//to check it
            ) {
                if !self.task_client.is_shutdown_poll() {
                    error!("{err}");
                }
            }
                }
                let recipient: AnonymousSenderTag= msg.sender_tag;                                        

                let publicKey=msg.anonymous_service_tag.unwrap();
              
                    println!("AnonymousSenderTag: {} wants surbs for service: {}",recipient,publicKey);
               
if let Err(err) = self
                        .reply_controller_sender
                        .serve_surbs_request_for_anonymous_service(recipient, publicKey)
                    {
                        if !self.task_client.is_shutdown_poll() {
                            error!("{err}");
                        }
                    
    }
                    continue;

}
           
            else if(matches!(msg.kind,RepliableMessageKind::ReturnedSurbsOfAnonymousService))
            {       
              //I should check if i had requested such surbs xD


        let data_message: Vec<u8> = match &msg.content {
    RepliableMessageContent::Data(data) => data.message.clone(),
    _ => Vec::new(), // return an empty Vec<u8> if it's not `Data`
};


            msg = self.verify_and_store_just_received_surbs_from_authority(msg);
            println!("Message (UTF-8): {}", String::from_utf8_lossy(&data_message));

                reconstructed.push(ReconstructedMessage::new(data_message, msg.sender_tag));

            continue;

            }
            else if(matches!(msg.kind,RepliableMessageKind::AnonymousSurbRequestWithoutRevealingMyGateway))//This should be removed.
        {   
                    continue;
        }

            let (reply_surbs, from_surb_request) = match msg.content {
                RepliableMessageContent::Data(content) => {
                    println!("data");
                    let reply_surbs = content.reply_surbs;
                    let message = content.message;

                    trace!(
                        "received message that also contained additional {} reply surbs from {:?}!",
                        reply_surbs.len(),
                        msg.sender_tag
                    );
                    
                  
                    reconstructed.push(ReconstructedMessage::new(message, msg.sender_tag));

                    (reply_surbs, false)
                }
                RepliableMessageContent::AdditionalSurbs(content) => {
                 


                    let reply_surbs = content.reply_surbs;

                    trace!(
                        "received additional {} reply surbs from {:?}!",
                        reply_surbs.len(),
                        msg.sender_tag
                    );
                                        
                    (reply_surbs, true)
                }
                RepliableMessageContent::Heartbeat(content) => {
                    let additional_reply_surbs = content.additional_reply_surbs;
                  //  println!("eshi je extra surbsre ksaerfe pompa me mikos {} ", additional_reply_surbs.iter().len());

                    error!("received a repliable heartbeat message - we don't know how to handle it yet (and we won't know until future PRs)");
                    (additional_reply_surbs, false)
                }
                RepliableMessageContent::DataV2(content) => {


                    let reply_surbs = content.reply_surbs;
            //    println!("eshi je kati lia surbsre datav2 ksaerfe pompa me mikos {} ", reply_surbs.iter().len());

                    let message = content.message;
                               
                    trace!(
                        "received message that also contained additional {} reply surbs from {:?}!",
                        reply_surbs.len(),
                        msg.sender_tag
                    );

                    reconstructed.push(ReconstructedMessage::new(message, msg.sender_tag));

                    (reply_surbs, false)
                }
                RepliableMessageContent::AdditionalSurbsV2(content) => {

                    let reply_surbs = content.reply_surbs;
            //    println!("eshi je kati lia extra v2 surbsre ksaerfe pompa me mikos {} ", reply_surbs.iter().len());

                    trace!(
                        "received additional {} reply surbs from {:?}!",
                        reply_surbs.len(),
                        msg.sender_tag
                    );
                             

                    (reply_surbs, true)
                }
                RepliableMessageContent::HeartbeatV2(content) => {
                    let additional_reply_surbs = content.additional_reply_surbs;
                    error!("received a repliable heartbeat message - we don't know how to handle it yet (and we won't know until future PRs)");
                    (additional_reply_surbs, false)
                }
            };

            if let Err(err) = self.reply_controller_sender.send_additional_surbs(
                msg.sender_tag,
                reply_surbs,
                from_surb_request,
            ) {
                if !self.task_client.is_shutdown_poll() {
                    error!("{err}");
                }
            }
            //Maybe will have a probelm with ownership

 
        }
        reconstructed
    }
    //dame kamni handle ta surbs pou aiteitai kapios
    fn handle_reconstructed_reply_messages(
        &mut self,
        msgs: Vec<ReplyMessage>,
    ) -> Vec<ReconstructedMessage> {
        let mut reconstructed = Vec::new();
        for msg in msgs {
            match msg.content {
                ReplyMessageContent::Data { message } => reconstructed.push(message.into()),
                ReplyMessageContent::SurbRequest { recipient, amount } => {
                    debug!("received request for {amount} additional reply SURBs from {recipient}");
                    println!("received request for {amount} additional reply SURBs from {recipient}");

                        if let Err(err) = self
                            .reply_controller_sender
                            .send_additional_surbs_request(*recipient, amount)
                        {
                            if !self.task_client.is_shutdown_poll() {
                                error!("{err}");
                            }
                    }
                }
            }
        }
        reconstructed
    }

    async fn handle_reconstructed_messages(&mut self, msgs: Vec<NymMessage>) {
        if msgs.is_empty() {
            return;
        }

        let mut plain_messages = Vec::new();
        let mut repliable_messages = Vec::new();
        let mut reply_messages = Vec::new();

        for msg in msgs {
            match msg {
                NymMessage::Plain(plain) => plain_messages.push(plain),
                NymMessage::Repliable(repliable) =>  {


   

        repliable_messages.push(repliable);
    },

                NymMessage::Reply(reply) => reply_messages.push(reply),
            }
        }

        let mut reconstructed_messages = self.handle_reconstructed_plain_messages(plain_messages);
        reconstructed_messages
            .append(&mut self.handle_reconstructed_repliable_messages(repliable_messages));
        reconstructed_messages
            .append(&mut self.handle_reconstructed_reply_messages(reply_messages));

        let mut inner_guard = self.inner.lock().await;
        debug!(
            "Adding {:?} new messages to the buffer!",
            reconstructed_messages.len()
        );

        if let Some(sender) = &inner_guard.message_sender {
            trace!("Sending reconstructed messages to announced sender");
            if let Err(err) = sender.unbounded_send(reconstructed_messages) {
                warn!("The reconstructed message receiver went offline without explicit notification (relevant error: - {err})");
                inner_guard.message_sender = None;
                inner_guard.messages.extend(err.into_inner());
            }
        } else {
            trace!("No sender available - buffering reconstructed messages");
            inner_guard.messages.extend(reconstructed_messages)
        }
    }

    // this function doesn't really belong here...
    fn get_reply_key<'a>(
        &self,
        raw_message: &'a mut [u8],
    ) -> Option<(SurbEncryptionKey, &'a mut [u8])> {
        let reply_surb_digest_size = ReplySurbKeyDigestAlgorithm::output_size();
        if raw_message.len() < reply_surb_digest_size {
            return None;
        }

        let possible_key_digest =
            EncryptionKeyDigest::clone_from_slice(&raw_message[..reply_surb_digest_size]);
        self.reply_key_storage
            .try_pop(possible_key_digest)
            .map(|reply_encryption_key| {
                (
                    *reply_encryption_key,
                    &mut raw_message[reply_surb_digest_size..],
                )
            })
    }

    async fn handle_new_received(
        &mut self,
        msgs: Vec<Vec<u8>>,
    ) -> Result<(), MessageRecoveryError> {
        trace!(
            "Processing {:?} new message that might get added to the buffer!",
            msgs.len()
        );

        let mut completed_messages = Vec::new();
        let mut inner_guard = self.inner.lock().await;

        // first check if this is a reply or a chunked message
        // note: there's a possible information leakage associated with this check https://github.com/nymtech/nym/issues/296
        for mut msg in msgs {
            // check first `HasherOutputSize` bytes if they correspond to known encryption key
            // if yes - this is a reply message
            let completed_message =
                if let Some((reply_key, reply_message)) = self.get_reply_key(&mut msg) {
                    inner_guard.process_received_reply(reply_message, reply_key)?
                } else {
                    inner_guard.process_received_regular_packet(msg)
                };

            if let Some(completed) = completed_message {
                debug!("received {completed}");
            println!("received {completed}");
                completed_messages.push(completed)
            }
        }

        // Cleanup stale buffers, if there are any fragments that simply never arrived.
        // We do this here as part of handling new received fragments so that we can keep the event
        // loop focused on processing new messages.
        inner_guard.cleanup_stale_buffers();

        drop(inner_guard);

        if !completed_messages.is_empty() {
            self.handle_reconstructed_messages(completed_messages).await
        }
        Ok(())
    }
}

pub enum ReceivedBufferMessage {
    // Signals a websocket connection (or a native implementation) was established and we should stop buffering messages,
    // and instead send them directly to the received channel
    ReceiverAnnounce(ReconstructedMessagesSender),

    // Explicit signal that Receiver connection will no longer accept messages
    ReceiverDisconnect,
}

struct RequestReceiver<R: MessageReceiver> {
    received_buffer: ReceivedMessagesBuffer<R>,
    query_receiver: ReceivedBufferRequestReceiver,
    task_client: TaskClient,
}

impl<R: MessageReceiver> RequestReceiver<R> {
    fn new(
        received_buffer: ReceivedMessagesBuffer<R>,
        query_receiver: ReceivedBufferRequestReceiver,
        task_client: TaskClient,
    ) -> Self {
        RequestReceiver {
            received_buffer,
            query_receiver,
            task_client,
        }
    }

    async fn handle_message(&mut self, message: ReceivedBufferMessage) {
        match message {
            ReceivedBufferMessage::ReceiverAnnounce(sender) => {
                self.received_buffer.connect_sender(sender).await;
            }
            ReceivedBufferMessage::ReceiverDisconnect => {
                self.received_buffer.disconnect_sender().await
            }
        }
    }

    async fn run(&mut self) {
        debug!("Started RequestReceiver with graceful shutdown support");
        while !self.task_client.is_shutdown() {
            tokio::select! {
                biased;
                _ = self.task_client.recv() => {
                    log::trace!("RequestReceiver: Received shutdown");
                }
                request = self.query_receiver.next() => {
                    if let Some(message) = request {
                        self.handle_message(message).await
                    } else {
                        log::trace!("RequestReceiver: Stopping since channel closed");
                        break;
                    }
                },
            }
        }
        self.task_client.recv().await;
        log::debug!("RequestReceiver: Exiting");
    }
}

struct FragmentedMessageReceiver<R: MessageReceiver> {
    received_buffer: ReceivedMessagesBuffer<R>,
    mixnet_packet_receiver: MixnetMessageReceiver,
    task_client: TaskClient,
}

impl<R: MessageReceiver> FragmentedMessageReceiver<R> {
    fn new(
        received_buffer: ReceivedMessagesBuffer<R>,
        mixnet_packet_receiver: MixnetMessageReceiver,
        task_client: TaskClient,
    ) -> Self {
        FragmentedMessageReceiver {
            received_buffer,
            mixnet_packet_receiver,
            task_client,
        }
    }

    async fn run(&mut self) -> Result<(), MessageRecoveryError> {
        debug!("Started FragmentedMessageReceiver with graceful shutdown support");
        while !self.task_client.is_shutdown() {
            tokio::select! {
                new_messages = self.mixnet_packet_receiver.next() => {
                    if let Some(new_messages) = new_messages {
                        self.received_buffer.handle_new_received(new_messages).await?;
                    } else {
                        log::trace!("FragmentedMessageReceiver: Stopping since channel closed");
                        break;
                    }
                },
                _ = self.task_client.recv_with_delay() => {
                    log::trace!("FragmentedMessageReceiver: Received shutdown");
                }
            }
        }
        self.task_client.recv_timeout().await;
        log::debug!("FragmentedMessageReceiver: Exiting");
        Ok(())
    }
}

pub(crate) struct ReceivedMessagesBufferController<R: MessageReceiver> {
    fragmented_message_receiver: FragmentedMessageReceiver<R>,
    request_receiver: RequestReceiver<R>,
}

impl<R: MessageReceiver + Clone + Send + 'static> ReceivedMessagesBufferController<R> {
    pub(crate) fn new(
        local_encryption_keypair: Arc<x25519::KeyPair>,
        query_receiver: ReceivedBufferRequestReceiver,
        mixnet_packet_receiver: MixnetMessageReceiver,
        reply_key_storage: SentReplyKeys,
        reply_controller_sender: ReplyControllerSender,
        metrics_reporter: ClientStatsSender,
        task_client: TaskClient,
    ) -> Self {
        let received_buffer = ReceivedMessagesBuffer::new(
            local_encryption_keypair,
            reply_key_storage,
            reply_controller_sender,
            metrics_reporter,
            task_client.fork("received_messages_buffer"),
        );

        ReceivedMessagesBufferController {
            fragmented_message_receiver: FragmentedMessageReceiver::new(
                received_buffer.clone(),
                mixnet_packet_receiver,
                task_client.fork("fragmented_message_receiver"),
            ),
            request_receiver: RequestReceiver::new(
                received_buffer,
                query_receiver,
                task_client.with_suffix("request_receiver"),
            ),
        }
    }

    pub fn start(self) {
        let mut fragmented_message_receiver = self.fragmented_message_receiver;
        let mut request_receiver = self.request_receiver;

        spawn_future(async move {
            match fragmented_message_receiver.run().await {
                Ok(_) => {}
                Err(e) => error!("{e}"),
            }
        });
        spawn_future(async move {
            request_receiver.run().await;
        });
    }
}
