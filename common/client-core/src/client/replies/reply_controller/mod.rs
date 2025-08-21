// Copyright 2022 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: Apache-2.0

use crate::client::real_messages_control::acknowledgement_control::PendingAcknowledgement;
use crate::client::real_messages_control::message_handler::{
    self,anonymous_service_tag_for_anonymous_communication,get_authority_keypair,insert_buffered_message_due_to_insufficient_surbs,get_buffered_message_if_sufficient_surbs,encrypt_request_kind,get_or_insert_x25519_for_tag,get_intermediate_rendezvous_node,insert_pending_ack, get_anonymous_keypair,generate_crypto_number,is_anonymous_service_mode_enabled, FragmentWithMaxRetransmissions, MessageHandler, PreparationError,ClientRole,find_keypair_by_anonymous_tag,get_client_role,insert_bigint_for_key,get_bigint_for_key,AnonymousServiceRequest,AnonymousServiceRequestKind,SurbWrappedPreparationError
};
use num_bigint::BigUint;

use nym_sphinx::anonymous_replies::requests::{RepliableMessage, ReplyMessage,RepliableMessageContent};
use std::mem::size_of_val;
use nym_sphinx::params::PacketType;

use crate::client::replies::reply_storage::CombinedReplyStorage;
use futures::channel::oneshot;
use futures::StreamExt;
use log::{debug, error, info, trace, warn};
use nym_sphinx::addressing::clients::Recipient;
use nym_sphinx::anonymous_replies::requests::AnonymousSenderTag;
use nym_sphinx::anonymous_replies::ReplySurb;
use nym_sphinx::anonymous_replies::{SurbWithMac,AnonymousServiceImplementation_put,AnonymousServiceImplementation_count,AnonymousServiceImplementation_extract};
use nym_sphinx::chunking::fragment::FragmentIdentifier;
use nym_task::connections::{ConnectionId, TransmissionLane};
use nym_task::TaskClient;
use rand::{CryptoRng, Rng};
use std::cmp::{max, min};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Weak};
use std::time::Duration;
use time::OffsetDateTime;
use nym_crypto::asymmetric::x25519;
use nym_sphinx::message::NymMessage;
//use nym_client_core_surb_storage::surb_storage::{SurbWithMac,AnonymousServiceImplementation_put,AnonymousServiceImplementation_count,AnonymousServiceImplementation_take,AnonymousServiceImplementation_extract};
use crate::client::helpers::new_interval_stream;
use crate::client::transmission_buffer::TransmissionBuffer;
use crate::config;
use brotli::CompressorWriter;
use std::io::Write;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519PrivateKey, EphemeralSecret};

pub(crate) use requests::{ReplyControllerMessage, ReplyControllerReceiver, ReplyControllerSender};
pub mod requests;

// this is still left as a separate config so I wouldn't need to replace it everywhere
// plus its not unreasonable to think that we might need something outside config::ReplySurbs struct
pub struct Config {
    reply_surbs: config::ReplySurbs,
}

impl Config {
    pub(crate) fn new(reply_surbs_cfg: config::ReplySurbs) -> Self {
        Self {
            reply_surbs: reply_surbs_cfg,
        }
    }
}



// the purpose of this task:
// - buffers split messages from input message listener if there were insufficient surbs to send them
// - upon getting extra surbs, resends them
// - so I guess it will handle all 'RepliableMessage' and requests from 'ReplyMessage'
// - replies to "give additional surbs" requests
// - will reply to future heartbeats

pub type MaxRetransmissions = Option<u32>;

// TODO: this should be split into ingress and egress controllers
// because currently its trying to perform two distinct jobs
pub struct ReplyController<R> {
    config: Config,

    // TODO: incorporate that field at some point
    // and use binomial distribution to determine the expected required number
    // of surbs required to send the message through
    // expected_reliability: f32,
    request_receiver: ReplyControllerReceiver,
    pending_replies:
        HashMap<AnonymousSenderTag, TransmissionBuffer<FragmentWithMaxRetransmissions>>,

    /// Retransmission packets that have already timed out and are waiting for additional reply SURBs
    /// so that they could be sent back to the network. Once we receive more SURBs, we should send them ASAP.
    // TODO: when purging stale entries, we must take extra care to also purge all pending ACK data!!
    pending_retransmissions:
        HashMap<AnonymousSenderTag, BTreeMap<FragmentIdentifier, Weak<PendingAcknowledgement>>>,
    sender_surbs: HashMap<AnonymousSenderTag, Vec<ReplySurb>>,

    message_handler: MessageHandler<R>,
    full_reply_storage: CombinedReplyStorage,

    // Listen for shutdown signals
    task_client: TaskClient,
}

impl<R> ReplyController<R>
where
    R: CryptoRng + Rng,
{
    pub(crate) fn new(
        config: Config,
        message_handler: MessageHandler<R>,
        full_reply_storage: CombinedReplyStorage,
        request_receiver: ReplyControllerReceiver,
        task_client: TaskClient,
    ) -> Self {
        ReplyController {
            config,
            request_receiver,
            pending_replies: HashMap::new(),
            pending_retransmissions: HashMap::new(),
            sender_surbs: HashMap::new(),
            message_handler,
            full_reply_storage,
            task_client,
        }
    }

    fn insert_pending_replies<I: IntoIterator<Item = FragmentWithMaxRetransmissions>>(
        &mut self,
        recipient: &AnonymousSenderTag,
        fragments: I,
        lane: TransmissionLane,
    ) {
        trace!("buffering pending replies for {recipient}");
        self.pending_replies
            .entry(*recipient)
            .or_insert_with(TransmissionBuffer::new)
            .store(&lane, fragments)
    }

    fn re_insert_pending_replies(
        &mut self,
        recipient: &AnonymousSenderTag,
        fragments: Vec<(TransmissionLane, FragmentWithMaxRetransmissions)>,
    ) {
        trace!("re-inserting pending replies for {recipient}");
        // the buffer should ALWAYS exist at this point, if it doesn't, it's a bug...
        self.pending_replies
            .entry(*recipient)
            .or_insert_with(TransmissionBuffer::new)
            .store_multiple(fragments)
    }

    fn re_insert_pending_retransmission(
        &mut self,
        recipient: &AnonymousSenderTag,
        data: Vec<Arc<PendingAcknowledgement>>,
    ) {
        trace!("re-inserting pending retransmissions for {recipient}");
        // the underlying entry MUST exist as we've just got data from there
        let map_entry = self
            .pending_retransmissions
            .get_mut(recipient)
            .expect("our pending retransmission entry is somehow gone!");

        for pending in data {
            // if it's 0, we don't need to do anything - we just got that ack!
            if Arc::strong_count(&pending) > 1 {
                let id = pending.inner_fragment_identifier();
                let downgraded = Arc::downgrade(&pending);
                map_entry.insert(id, downgraded);
            }
        }
    }

    fn should_request_more_surbs(&self, target: &AnonymousSenderTag) -> bool {
        trace!("checking if we should request more surbs from {target}");

        let pending_queue_size = self
            .pending_replies
            .get(target)
            .map(|pending_queue| pending_queue.total_size())
            .unwrap_or_default();

        let retransmission_queue = self
            .pending_retransmissions
            .get(target)
            .map(|pending_queue| pending_queue.len())
            .unwrap_or_default();

        let total_queue = pending_queue_size + retransmission_queue;

        let available_surbs = self
            .full_reply_storage
            .surbs_storage_ref()
            .available_surbs(target);
        let pending_surbs = self
            .full_reply_storage
            .surbs_storage_ref()
            .pending_reception(target) as usize;
        let min_surbs_threshold = self
            .full_reply_storage
            .surbs_storage_ref()
            .min_surb_threshold();
        let max_surbs_threshold = self
            .full_reply_storage
            .surbs_storage_ref()
            .max_surb_threshold();
        let min_surbs_threshold_buffer =
            self.config.reply_surbs.minimum_reply_surb_threshold_buffer;

        // After clearing the queue, we want to have at least `min_surbs_threshold` surbs available
        // and reserved for requesting additional surbs, and in addition to that we also want to
        // have `min_surbs_threshold_buffer` surbs available proactively.
        let target_surbs_after_clearing_queue = min_surbs_threshold + min_surbs_threshold_buffer;

        // Check if we have enough surbs to handle the total queue and maintain minimum thresholds
        let total_required_surbs = total_queue + target_surbs_after_clearing_queue;
        let total_available_surbs = pending_surbs + available_surbs;

        debug!("total queue size: {total_queue} = pending data {pending_queue_size} + pending retransmission {retransmission_queue}, available surbs: {available_surbs} pending surbs: {pending_surbs} threshold range: {min_surbs_threshold}..+{min_surbs_threshold_buffer}..{max_surbs_threshold}");

        // We should request more surbs if:
        // 1. We haven't hit the maximum surb threshold, and
        // 2. We don't have enough surbs to handle the queue plus minimum thresholds
        let is_below_max_threshold = total_available_surbs < max_surbs_threshold;
        let is_below_required_surbs = total_available_surbs < total_required_surbs;

        is_below_max_threshold && is_below_required_surbs
    }
   
    async fn handle_send_reply(
        &mut self,
        recipient_tag: AnonymousSenderTag,
        data: Vec<u8>,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {
        if !self
            .full_reply_storage
            .surbs_storage_ref()
            .contains_surbs_for(&recipient_tag)
        {
            println!("received reply request for {:?} but we don't have any surbs stored for that recipient!", recipient_tag);
            warn!("received reply request for {:?} but we don't have any surbs stored for that recipient!", recipient_tag);
                        if(!is_anonymous_service_mode_enabled()){//to put it up, letting it here for debugging
                            println!("I was going to return");
        //    return;
                        }
        }
        println!("handling reply to {:?}", recipient_tag);

        trace!("handling reply to {:?}", recipient_tag);
        let mut fragments = self.message_handler.split_reply_message(data);
        let total_size = fragments.len();
        trace!("This reply requires {:?} SURBs", total_size);
        println!("This reply requires {:?} SURBs", total_size);

        let available_surbs = self
            .full_reply_storage
            .surbs_storage_ref()
            .available_surbs(&recipient_tag);
        let min_surbs_threshold = self
            .full_reply_storage
            .surbs_storage_ref()
            .min_surb_threshold();
        println!("handle_send_reply:available surbs:{}",available_surbs);
        let max_to_send = if available_surbs > min_surbs_threshold {
            min(fragments.len(), available_surbs - min_surbs_threshold)
        } else {
            0
        };

        if max_to_send > 0 {
            let (surbs, _surbs_left) = self
                .full_reply_storage
                .surbs_storage_ref()
                .get_reply_surbs(&recipient_tag, max_to_send);

            if let Some(reply_surbs) = surbs {
                let to_send = fragments
                    .drain(..max_to_send)
                    .map(|f| FragmentWithMaxRetransmissions {
                        fragment: f,
                        max_retransmissions,
                    })
                    .collect::<Vec<_>>();

                if let Err(err) = self
                    .message_handler
                    .try_send_reply_chunks_on_lane(
                        recipient_tag,
                        to_send.clone(),
                        reply_surbs,
                        lane,
                    )
                    .await
                {
                    let err = err.return_unused_surbs(
                        self.full_reply_storage.surbs_storage_ref(),
                        &recipient_tag,
                    );
                    warn!("failed to send reply to {recipient_tag}: {err}");
                    info!(
                        "buffering {no_fragments} fragments for {recipient_tag}",
                        no_fragments = to_send.len()
                    );
                    self.insert_pending_replies(&recipient_tag, to_send, lane);
                }
            }
        }
        else
        {
            println!("Not enough surbs");//
        }

        // if there's leftover data we didn't send because we didn't have enough (or any) surbs - buffer it
        if !fragments.is_empty() {
            // Ideally we should have enough surbs above the minimum threshold to handle sending
            // new replies without having to first request more surbs. That's why I'd like to log
            // these cases as they might indicate a problem with the surb management.
            debug!(
                "buffering {no_fragments} fragments for {recipient_tag}",
                no_fragments = fragments.len()
            );
            let fragments: Vec<_> = fragments
                .into_iter()
                .map(|fragment| FragmentWithMaxRetransmissions {
                    fragment,
                    max_retransmissions,
                })
                .collect();
            self.insert_pending_replies(&recipient_tag, fragments, lane);
        }

        if self.should_request_more_surbs(&recipient_tag) {
            self.request_reply_surbs_for_queue_clearing(recipient_tag)
                .await;
        }
    }
pub async fn fragments_needed_for_surbs(&mut self, sender_tag: AnonymousSenderTag,data:Vec<u8>, n_surbs: usize) -> usize {
    // Step 1: Generate SURBs
let Ok((reply_surbs, _)) = self
    .message_handler
    .generate_reply_surbs_with_keys(n_surbs.clone())
    .await
else {
    return 100; // or handle the error however you want
};

    // Step 2: Construct the message with SURBs in the `reply_surbs` field
    let message = NymMessage::new_repliable(
        RepliableMessage::new_data(
            true,                // expect_reply
            Vec::new(),          // empty data
            sender_tag,
            reply_surbs,
        )
    );

    // Step 3: Get optimal packet size for this message
    let optimal_packet_size = self.message_handler.optimal_packet_size(&message);

    // Step 4: Pad and split message into fragments
    let fragments = self
        .message_handler
        .message_preparer
        .pad_and_split_message(message, optimal_packet_size);

    // Step 5: Return fragment count
    fragments.len()
}

//This is a new functionality for returning surbs anonymously. I could also do it in the message handler. Also, it would be good to modify the minimum amount of surbs required on the config, based on the number of surbs i send here.
    pub async fn handle_send_surbs_request_anonymously_without_revealing_my_gateway(
        &mut self,
        recipient_tag: AnonymousSenderTag,
        amount: usize,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {
        if !self
            .full_reply_storage
            .surbs_storage_ref()
            .contains_surbs_for(&recipient_tag)
        {
            println!("I was going to send surb request with a rendevouz point request for {:?} but we don't have any surbs stored for that recipient!", recipient_tag);
            warn!("received anonymous surb request for {:?} but we don't have any surbs stored for that recipient!", recipient_tag);
             return;
        }

        let Some(sender_tag) = anonymous_service_tag_for_anonymous_communication(recipient_tag) 
        else {
            println!("❌ Failed to derive AnonymousSenderTag for communication.");
            return;
        };
        
        
   let (_, corresponding_keypair_of_tag) = match find_keypair_by_anonymous_tag(recipient_tag) {
    Some(pair) => pair,
    None => {
        if is_anonymous_service_mode_enabled() {
            match get_anonymous_keypair() {
                Some(kp) => (kp.public_key().clone(), (*kp).clone()),
                None => {
                    eprintln!("❌ Anonymous service mode enabled, but no static keypair set.");
                    return; // early return
                }
            }
        } else {
            eprintln!("❌ No keypair found for the given AnonymousSenderTag.");
            return; // early return
        }
    }
};

    let keypair=get_or_insert_x25519_for_tag(&recipient_tag);
        //Here I send and a public key to allow the other side to encrypt with my key the request.
        let kind=AnonymousServiceRequestKind::CanYouEstablishRendezvousPointRequestAndAskingToPutThereSomeSurbs {amount: (amount as u32),x25519_pubkey: keypair.public};
        let nonce = generate_crypto_number(); // any unique value
        let nym_http=AnonymousServiceRequest::new_signed(&corresponding_keypair_of_tag,kind,nonce);
        

     //CALCULATE HOW MANY SURBS WILL BE NEEDED FOR PREPARING A MESSAGE WITH AMOUNT SURBS+ For sending something else.
        //I should also calculate how many surbs it needs to returning them back
    let reply_surbs = self
        .message_handler
        .generate_reply_surbs_save_them_and_return_them(1)
        .await;
        //The reason we put our amount there, is because we do not wantZ

        let message = NymMessage::new_repliable(RepliableMessage::new_data(
                    true,
                    nym_http.to_bytes(),
                    sender_tag,
                    reply_surbs,
                ));

        let mut fragments = self.message_handler.split_reply_for_anonymous_service_surbs(message);
        println!("amount of surbs required for requesting surbs anonymously {}",fragments.len());
        let total_size = fragments.len();
        trace!("This reply requires {:?} SURBs", total_size);
        println!("sending the request for surbs requires {} surbs", total_size);

        let available_surbs = self
            .full_reply_storage
            .surbs_storage_ref()
            .available_surbs(&recipient_tag);

        println!("handle_send_surbs_request_anonymously_without_revealing_my_gateway:available surbs:{}",available_surbs);

        if available_surbs >= fragments.len() {
            let (surbs, _surbs_left) = self
                .full_reply_storage
                .surbs_storage_ref()
                .get_reply_surbs(&recipient_tag, fragments.len());

            if let Some(reply_surbs) = surbs {
                let to_send = fragments
                    .drain(..fragments.len())
                    .map(|f| FragmentWithMaxRetransmissions {
                        fragment: f,
                        max_retransmissions,
                    })
                    .collect::<Vec<_>>();

                if let Err(err) = self
                    .message_handler
                    .try_send_reply_chunks_on_lane(
                        recipient_tag,
                        to_send.clone(),
                        reply_surbs,
                        lane,
                    )
                    .await
                {
                    let err = err.return_unused_surbs(
                        self.full_reply_storage.surbs_storage_ref(),
                        &recipient_tag,
                    );
                    warn!("failed to send reply to {recipient_tag}: {err}");
                    info!(
                        "buffering {no_fragments} fragments for {recipient_tag}",
                        no_fragments = to_send.len()
                    );
                    self.insert_pending_replies(&recipient_tag, to_send, lane);
                }
            }
        }
        else
        {
            //I should return here
                println!("handle_send_surbs_request_anonymously_without_revealing_my_gateway Not enough surbs. returning");//
            return;
        }


    }
fn surbs_to_bytes(surbs: &[ReplySurb]) -> Vec<u8> {
    let mut result = Vec::new();
    for surb in surbs {
        let bytes = surb.to_bytes();
        let len = bytes.len() as u32; // assume < 4GB per SURB
        result.extend_from_slice(&len.to_be_bytes()); // write length prefix
        result.extend_from_slice(&bytes);             // write surb itself
    }
    result
}



//This is a new functionality for returning surbs anonymously. I coudl also do it in the message handler. Also, it would be good to modify the minimum amount of surbs required on the config, based on the number of surbs i send here.
    async fn handle_serve_surbs_request_as_reply_anonymously_without_revealing_any_gateway(
        &mut self,
        recipient_tag: AnonymousSenderTag,
        recipient_pubkey: X25519PublicKey,
        amount: usize,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {

        //Maybe I should remove this check
        if !self
            .full_reply_storage
            .surbs_storage_ref()
            .contains_surbs_for(&recipient_tag)
        {
            println!("received  rendevouz surb request for {:?} but we don't have any surbs stored for that recipient! If we had at least some surbs, we would send a request through the authority", recipient_tag);
            warn!("received reply request for {:?} but we don't have any surbs stored for that recipient!", recipient_tag);
            return;
        }
        
        println!("Creating a Rendevouz point and sending some surbs there {}",recipient_tag);

        trace!("handling reply to {:?}", recipient_tag);
        //Maybe I can obfuscate a bit more my communication here and put a random tag?.
        let Some(sender_tag) = anonymous_service_tag_for_anonymous_communication(recipient_tag) else {
            println!("❌ Failed to derive AnonymousSenderTag for anonymous communication. Either you are authority and you did not setup your keys or you did not establish communication previously with this anonymous service");
            return;
        };
   let rendevouz_point = match get_intermediate_rendezvous_node() {
    Some(point) => point,
    None => return,
};
println!("Extracted rendevouz point");

let (_, keypair) = match find_keypair_by_anonymous_tag(recipient_tag) {
    Some(pair) => pair,
    None => {
        if is_anonymous_service_mode_enabled() {
            match get_anonymous_keypair() {
                Some(kp) => (kp.public_key().clone(), (*kp).clone()),
                None => {
                    eprintln!("❌ Anonymous service mode enabled, but no static keypair set.");
                    return; // early return
                }
            }
        } else {
            eprintln!("❌ No keypair found for the given AnonymousSenderTag.");
            return; // early return
        }
    }
};
println!("sending it");
    //We calculate some surbs to send to the rendevouz point and from there will be returned to the final dst.
    let reply_surbs=self.message_handler.generate_reply_surbs_save_them_and_return_them(amount).await;//testing
    //This is the final packet that will be sent to the rendevouz point. When someone will give the secret number, it will be returned there
    let kind: AnonymousServiceRequestKind = AnonymousServiceRequestKind::RendezvousSurbResponse { surbs: reply_surbs };
    let encrypted_kind=encrypt_request_kind(kind,&recipient_pubkey);
    let nonce = generate_crypto_number();
    let encrypted_kind_that_will_be_sent_to_rendevouz = AnonymousServiceRequest::new_signed(&keypair, encrypted_kind, nonce.clone());
    //Here we willcalculate know how many fragments the other person needs to retrieve it. So he will send amount+some constant to the rendevouz point to retrieve it.
    let mut fragments = self.message_handler.split_reply_message(encrypted_kind_that_will_be_sent_to_rendevouz.to_bytes());

    //This is the packet that will be stored and will be sent when we will receive an ACK from the rendevouz point
    let nonce_of_second_packet = generate_crypto_number();
    //We store the amount of SURBs that this packet needs. The rendevouz point and the nonce of the packet that will be buffered to the rendevouz point.
    let kind_of_packet_that_the_requester_wants = AnonymousServiceRequestKind::RendezvousPoint {
        amount_to_receive: fragments.len() as u32,
        recipient: rendevouz_point,
        nonce_of_packet_stored_there: nonce.clone(),
    };

    let request = AnonymousServiceRequest::new_signed(&keypair, kind_of_packet_that_the_requester_wants, nonce_of_second_packet.clone());
    insert_pending_ack(nonce.clone(),recipient_tag.clone(),request);
        //I should change 10 with a constant, which indicates the number of surbs need for receiving an ack.

    let reply_surbs_for_rendevouz_point=self.message_handler.generate_reply_surbs_save_them_and_return_them(10).await;//testing with 10. it will just send an ack. It could be a constant. Todo
    //let random_tag=self.message_handler.create_a_random_tag();

  let message = NymMessage::new_repliable(RepliableMessage::new_data(
            self.message_handler.config.use_legacy_sphinx_format,
            encrypted_kind_that_will_be_sent_to_rendevouz.to_bytes(),
            sender_tag.clone(),//To see how I can obfuscate this
            reply_surbs_for_rendevouz_point,
        ));

        self.message_handler.try_split_and_send_non_reply_message(
            message,
            rendevouz_point,
            lane,
            PacketType::Mix,
            max_retransmissions,
        )
        .await;
    }
async fn handle_send_nym_http_reply(
        &mut self,
        recipient_tag: AnonymousSenderTag,
        data: Vec<u8>,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {

        if !self
            .full_reply_storage
            .surbs_storage_ref()
            .contains_surbs_for(&recipient_tag)
        {
                  // self.
                  println!("insuficient surbs for {} handle_send_nym_http_reply",recipient_tag);
                  return;
        }
        
        println!("handling reply to {:?}", recipient_tag);
        trace!("handling reply to {}", recipient_tag);

         let Some(sender_tag) = anonymous_service_tag_for_anonymous_communication(recipient_tag) else {
            println!("❌ Failed to derive AnonymousSenderTag for anonymous communication. Either you are authority and you did not setup your keys or you did not establish communication previously with this anonymous service");
            return;
        };


        let reply_surbs: Vec<ReplySurb>=self.message_handler.generate_reply_surbs_save_them_and_return_them(10).await;//testing
                let message = NymMessage::new_repliable(RepliableMessage::new_data(
                    true,
                    data.clone(),
                    sender_tag,
                    reply_surbs,
                ));
                        let optimal_packet_size=self.message_handler.optimal_packet_size(&message);
       let mut fragments= self.message_handler.message_preparer.pad_and_split_message(message, optimal_packet_size);

        let total_size = fragments.len();
        trace!("This reply requires {:?} SURBs", total_size);
        println!("This reply requires {:?} SURBs", total_size);

        let available_surbs = self
            .full_reply_storage
            .surbs_storage_ref()
            .available_surbs(&recipient_tag);
        let min_surbs_threshold = self
            .full_reply_storage
            .surbs_storage_ref()
            .min_surb_threshold();
        println!("handle_send_nym_http_reply: available surbs:{}",available_surbs);
        
let diff = if available_surbs >= min_surbs_threshold {
    available_surbs - min_surbs_threshold
} else {
    min_surbs_threshold - available_surbs
};

        if fragments.len() <= diff
        {
            let (surbs, _surbs_left) = self
                .full_reply_storage
                .surbs_storage_ref()
                .get_reply_surbs(&recipient_tag, fragments.len());

            if let Some(reply_surbs) = surbs {
                let to_send = fragments
                    .drain(..fragments.len())
                    .map(|f| FragmentWithMaxRetransmissions {
                        fragment: f,
                        max_retransmissions,
                    })
                    .collect::<Vec<_>>();

                if let Err(err) = self
                    .message_handler
                    .try_send_reply_chunks_on_lane(
                        recipient_tag,
                        to_send.clone(),
                        reply_surbs,
                        lane,
                    )
                    .await
                {
                    let err = err.return_unused_surbs(
                        self.full_reply_storage.surbs_storage_ref(),
                        &recipient_tag,
                    );
                    warn!("failed to send reply to {recipient_tag}: {err}");
                    info!(
                        "buffering {no_fragments} fragments for {recipient_tag}",
                        no_fragments = to_send.len()
                    );
                    self.insert_pending_replies(&recipient_tag, to_send, lane);
                }
            }
        }
        else
        {
                        println!("Not enough surbs. Calling request_additional_reply_surbs.");
                    insert_buffered_message_due_to_insufficient_surbs(recipient_tag.clone(), (fragments.len()+min_surbs_threshold) as u32, data.clone());;
                     if let Err(err) = self
            .request_additional_reply_surbs(recipient_tag, (fragments.len()+5) as u32)
            .await
        {
            println!("{err}");
        }

            //Here I should return an error to be handled.Maybe I should add a new queue per message.

        }
    }

   async fn request_additional_reply_surbs(
    &mut self,
    target: AnonymousSenderTag,
    amount: u32,
) -> Result<(), PreparationError> {
    debug!("requesting {amount} additional reply surbs for {target}");

    let reply_surb = self
        .full_reply_storage
        .surbs_storage_ref()
        .get_reply_surb_ignoring_threshold(&target)
        .and_then(|(reply_surb, _)| reply_surb)
        .ok_or(PreparationError::NotEnoughSurbs {
            available: 0,
            required: 1,
        })?;

    match self
        .message_handler
        .try_request_additional_reply_surbs(target, reply_surb, amount)
        .await
    {
        Err(SurbWrappedPreparationError::NotAllowedForAnonymousMode) => {
            println!("🔒 Request blocked: not allowed to reveal gateway in anonymous mode.");
            //Now we will send a reply that requests SURBs anonymously, without revealing our gateway
            //To add Public Key communication soon
            //The amount would be good to be plus something

            self.handle_send_surbs_request_anonymously_without_revealing_my_gateway(target,amount as usize,TransmissionLane::General,None).await
        }

        Err(e) => {
            let err = e.return_unused_surbs(self.full_reply_storage.surbs_storage_ref(), &target);
            warn!("failed to request additional surbs from {:?} - {err}", target);
            return Err(err);
        }

        Ok(()) => {
            self.full_reply_storage
                .surbs_storage_ref()
                .increment_pending_reception(&target, amount);
        }
    }

    Ok(())
}


    async fn try_clear_pending_retransmission(&mut self, target: AnonymousSenderTag) {
        trace!("trying to clear pending retransmission queue");
        let available_surbs = self
            .full_reply_storage
            .surbs_storage_ref()
            .available_surbs(&target);
        let min_surbs_threshold = self
            .full_reply_storage
            .surbs_storage_ref()
            .min_surb_threshold();

        let max_to_clear = if available_surbs > min_surbs_threshold {
            available_surbs - min_surbs_threshold
        } else {
            trace!("we don't have enough surbs for retransmission queue clearing...");
            return;
        };
        trace!("we can clear up to {max_to_clear} entries");

        let Some(pending) = self.pending_retransmissions.get_mut(&target) else {
            trace!("there are no pending retransmissions for {target}!");
            return;
        };

        let mut to_take = Vec::new();

        while to_take.len() < max_to_clear {
            if let Some((_, data)) = pending.pop_first() {
                // no need to do anything if we failed to upgrade the reference,
                // it means we got the ack while the data was waiting in the queue
                if let Some(upgraded) = data.upgrade() {
                    to_take.push(upgraded)
                }
            } else {
                // our map is empty!
                break;
            }
        }

        if to_take.is_empty() {
            // no need to do anything
            return;
        }

        let (surbs_for_reply, _) = self
            .full_reply_storage
            .surbs_storage_ref()
            .get_reply_surbs(&target, to_take.len());

        let Some(surbs_for_reply) = surbs_for_reply else {
            error!("somehow different task has stolen our reply surbs! - this should have been impossible");
            self.re_insert_pending_retransmission(&target, to_take);
            return;
        };

        let to_send_vec = to_take.iter().map(|ack| ack.fragment_data()).collect();

        let prepared_fragments = match self
            .message_handler
            .prepare_reply_chunks_for_sending(to_send_vec, surbs_for_reply)
            .await
        {
            Ok(prepared) => prepared,
            Err(err) => {
                let err =
                    err.return_unused_surbs(self.full_reply_storage.surbs_storage_ref(), &target);
                self.re_insert_pending_retransmission(&target, to_take);

                warn!(
                    "failed to clear pending retransmission queue for {:?} - {err}",
                    target
                );
                return;
            }
        };

        // we can't fail at this point, so drop all references to acks so that timer updates wouldn't blow up
        drop(to_take);

        self.message_handler
            .send_retransmission_reply_chunks(prepared_fragments, TransmissionLane::Retransmission)
            .await;
    }

    fn pop_at_most_pending_replies(
        &mut self,
        from: &AnonymousSenderTag,
        amount: usize,
    ) -> Option<Vec<(TransmissionLane, FragmentWithMaxRetransmissions)>> {
        // if possible, pop all pending replies, if not, pop only entries for which we'd have a reply surb
        let total = self.pending_replies.get(from)?.total_size();
        trace!("pending queue has {total} elements");
        if total == 0 {
            return None;
        }
        self.pending_replies
            .get_mut(from)?
            .pop_at_most_n_next_messages_at_random(amount)
    }

    async fn try_clear_pending_queue(&mut self, target: AnonymousSenderTag) {
        trace!("trying to clear pending queue");
        let available_surbs = self
            .full_reply_storage
            .surbs_storage_ref()
            .available_surbs(&target);
        let min_surbs_threshold = self
            .full_reply_storage
            .surbs_storage_ref()
            .min_surb_threshold();

        let max_to_clear = if available_surbs > min_surbs_threshold {
            available_surbs - min_surbs_threshold
        } else {
            trace!("we don't have enough surbs for queue clearing...");
            return;
        };
        trace!("we can clear up to {max_to_clear} entries");

        // we're guaranteed to not get more entries than we have reply surbs for
        if let Some(to_send) = self.pop_at_most_pending_replies(&target, max_to_clear) {
            let to_send_clone = to_send.clone();

            if to_send_clone.is_empty() {
                panic!(
                    "please let the devs know if you ever see this message (reply_controller.rs)"
                );
            }

            let (surbs_for_reply, _) = self
                .full_reply_storage
                .surbs_storage_ref()
                .get_reply_surbs(&target, to_send_clone.len());

            let Some(surbs_for_reply) = surbs_for_reply else {
                error!("somehow different task has stolen our reply surbs! - this should have been impossible");
                self.re_insert_pending_replies(&target, to_send);
                return;
            };

            if let Err(err) = self
                .message_handler
                .try_send_reply_chunks(target, to_send_clone, surbs_for_reply)
                .await
            {
                let err =
                    err.return_unused_surbs(self.full_reply_storage.surbs_storage_ref(), &target);
                self.re_insert_pending_replies(&target, to_send);
                warn!("failed to clear pending queue for {:?} - {err}", target);
            }
        } else {
            trace!("the pending queue is empty");
        }
    }

    
    async fn handle_received_surbs(
        &mut self,
        from: AnonymousSenderTag,
        reply_surbs: Vec<ReplySurb>,
        from_surb_request: bool,
    ) {
        println!("handling received surbs");

        trace!("handling received surbs");
        // clear the requesting flag since we should have been asking for surbs
        self.full_reply_storage
            .surbs_storage_ref()
            .reset_surbs_last_received_at(&from);
        if from_surb_request {
            self.full_reply_storage
                .surbs_storage_ref()
                .decrement_pending_reception(&from, reply_surbs.len() as u32);
        }


        // store received surbs
        self.full_reply_storage
            .surbs_storage_ref()
            .insert_surbs(&from, reply_surbs);
        println!("Inserted surbs for {}",from);
        let mut available_surbs=self.full_reply_storage.surbs_storage_ref().available_surbs(&from);
    while available_surbs > 0 {
        // Try getting a message that fits within available_surbs
        if let Some((required, request)) =
            get_buffered_message_if_sufficient_surbs(&from, available_surbs as u32)
        {
            println!("Sending");
           self
                .handle_send_nym_http_reply(from.clone(), request, TransmissionLane::General, None)
                .await;

            available_surbs.saturating_sub(required);
        } 
        else {
            break;
        }
    }

        // use as many as we can for clearing pending retransmission queue
        self.try_clear_pending_retransmission(from).await;

        // use as many as we can for clearing pending 'normal' queue
        self.try_clear_pending_queue(from).await;

        // if we have to, request more
        if self.should_request_more_surbs(&from) {
            self.request_reply_surbs_for_queue_clearing(from).await;
        }
    }

    async fn handle_surb_request(&mut self, recipient: Recipient, mut amount: u32) {
        // 1. check whether we sent any surbs in the past to this recipient, otherwise
        // they have no business in asking for more
        if !self
            .full_reply_storage
            .tags_storage_ref()
            .exists(&recipient)
        {

            println!("{recipient} asked us for reply SURBs even though we never sent them any anonymous messages before!");
            warn!("{recipient} asked us for reply SURBs even though we never sent them any anonymous messages before!");
            /*if(!is_anonymous_service_mode_enabled()){
                println!("No anonymous service mode is enabled so we   return");
                return;
            }*/
            
            
        }

        // 2. check whether the requested amount is within sane range
        if amount
            > self
                .config
                .reply_surbs
                .maximum_allowed_reply_surb_request_size
        {
            warn!("The requested reply surb amount is larger than our maximum allowed ({amount} > {}). Lowering it to a more sane value...", self.config.reply_surbs.maximum_allowed_reply_surb_request_size);
            amount = self
                .config
                .reply_surbs
                .maximum_allowed_reply_surb_request_size;
        }

        // 3. construct and send the surbs away
        // (send them in smaller batches to make the experience a bit smoother
        let mut remaining = amount;
        while remaining > 0 {
            let to_send = min(remaining, 100);
            if let Err(err) = self
                .message_handler
                .try_send_additional_reply_surbs(
                    recipient,
                    to_send,
                    nym_sphinx::params::PacketType::Mix,
                )
                .await
            {
                warn!("failed to send additional surbs to {recipient} - {err}");
            } else {
                trace!("sent {to_send} reply SURBs to {recipient}");
            }

            remaining -= to_send;
        }
    }

async fn handle_returning_surb_of_anonymous_service(
        &mut self,
    recipient_tag: AnonymousSenderTag,
    pk: nym_crypto::asymmetric::ed25519::PublicKey,
    ) {
        if !self
            .full_reply_storage
            .surbs_storage_ref()
            .contains_surbs_for(&recipient_tag)
        {
            if cfg!(feature = "debug_requesting_authority_service")
            {
                println!("received reply request for {:?} but we don't have any surbs stored for that recipient!", recipient_tag);
            }
            warn!("received reply request for {:?} but we don't have any surbs stored for that recipient!", recipient_tag);
            return;
        }
        let lane=TransmissionLane::General;
let max_retransmissions: Option<u32> = None;

        trace!("handling reply to {:?}", recipient_tag);
        let amount=self.config.reply_surbs.number_of_anonymous_service_surbs_return_per_request;
        println!("Amount of surbswithmac to send:{}",amount);
        let count: usize= amount as usize;
    let (status_code, data, reply_surbs_with_mac) = AnonymousServiceImplementation_extract(pk, count);
    //We have checked earlier that this is an authority nodes. So now if the reply_surbs_with_mac are zero, we should request for more to be returned to the authority node.
        if reply_surbs_with_mac.is_none() {
            println!(
                "[Anonymous Service] No reply SURBs with MAC were extracted for recipient tag {:?}",
                recipient_tag
            );
            
        match get_bigint_for_key(&pk) {
    Some(number) => {
        println!("Successfully extracted BigUint: {} and is going to be used to ask for some surbs", number);
                   if let Some(my_key_pair) = get_authority_keypair() {
    let posting_status_kind = AnonymousServiceRequestKind::PostSomeMoreSURBsToMyNode { nonce: (number.clone()) };

    let request_struct = AnonymousServiceRequest::new_signed(
        &my_key_pair,              // pass reference to cloned keypair
        posting_status_kind,
        generate_crypto_number(),  // Use same nonce as stored/processed if required
    );
   self.handle_send_reply(
            AnonymousSenderTag::from_pubkey(&pk.to_bytes()),
            request_struct.to_bytes(),
            lane,
            max_retransmissions,
        )
        .await;    
                   }
                   else
                   {
                    println!("No keypair of authority was extracted. Failed to send surbs filling request");
                   }
    
    }
    None => {
        println!("❌ Failed to extract BigUint for the provided public key.");
        return;
    }
}

 
        
} //else {
    //println!("[Anonymous Service] Error: authority address not set, cannot proceed with SURB request.");
//}
   

       // self.message_handler.get_or_create_sender_tag()
        let message =  NymMessage::new_repliable(RepliableMessage::new_data(
            self.message_handler.config.use_legacy_sphinx_format,
             data,
            recipient_tag,//to see what i will put here
             Vec::new(),
        ).with_anonymous_service_data_surbs_return_by_authority(&pk, reply_surbs_with_mac));

        let mut fragments = self.message_handler.split_reply_for_anonymous_service_surbs(message);
        let total_size = fragments.len();
        trace!("This reply requires {:?} SURBs", total_size);

        let available_surbs = self
            .full_reply_storage
            .surbs_storage_ref()
            .available_surbs(&recipient_tag);
        let min_surbs_threshold = self
            .full_reply_storage
            .surbs_storage_ref()
            .min_surb_threshold();

        let max_to_send = if available_surbs > min_surbs_threshold {
            min(fragments.len(), available_surbs - min_surbs_threshold)
        } else {
            0
        };

        if max_to_send > 0 {
            let (surbs, _surbs_left) = self
                .full_reply_storage
                .surbs_storage_ref()
                .get_reply_surbs(&recipient_tag, max_to_send);

            if let Some(reply_surbs) = surbs {
                let to_send = fragments
                    .drain(..max_to_send)
                    .map(|f| FragmentWithMaxRetransmissions {
                        fragment: f,
                        max_retransmissions,
                    })
                    .collect::<Vec<_>>();

                if let Err(err) = self
                    .message_handler
                    .try_send_reply_chunks_on_lane(
                        recipient_tag,
                        to_send.clone(),
                        reply_surbs,
                        lane,
                    )
                    .await
                {
                    let err = err.return_unused_surbs(
                        self.full_reply_storage.surbs_storage_ref(),
                        &recipient_tag,
                    );
                    warn!("failed to send reply to {recipient_tag}: {err}");
                    info!(
                        "buffering {no_fragments} fragments for {recipient_tag}",
                        no_fragments = to_send.len()
                    );
                    self.insert_pending_replies(&recipient_tag, to_send, lane);
                }
            }
        }

        // if there's leftover data we didn't send because we didn't have enough (or any) surbs - buffer it
        if !fragments.is_empty() {
            // Ideally we should have enough surbs above the minimum threshold to handle sending
            // new replies without having to first request more surbs. That's why I'd like to log
            // these cases as they might indicate a problem with the surb management.
            debug!(
                "buffering {no_fragments} fragments for {recipient_tag}",
                no_fragments = fragments.len()
            );
            let fragments: Vec<_> = fragments
                .into_iter()
                .map(|fragment| FragmentWithMaxRetransmissions {
                    fragment,
                    max_retransmissions,
                })
                .collect();
            self.insert_pending_replies(&recipient_tag, fragments, lane);
        }

        if self.should_request_more_surbs(&recipient_tag) {
            self.request_reply_surbs_for_queue_clearing(recipient_tag)
                .await;
        }
    }

    fn buffer_pending_ack(
        &mut self,
        recipient: AnonymousSenderTag,
        ack_ref: Arc<PendingAcknowledgement>,
        weak_ack_ref: Weak<PendingAcknowledgement>,
    ) {
        let frag_id = ack_ref.inner_fragment_identifier();
        if let Some(existing) = self.pending_retransmissions.get_mut(&recipient) {
            if let Entry::Vacant(e) = existing.entry(frag_id) {
                e.insert(weak_ack_ref);
            } else {
                warn!("we're already trying to retransmit {frag_id}. We must be really behind in surbs!");
            }
        } else {
            let mut inner = BTreeMap::new();
            inner.insert(frag_id, weak_ack_ref);
            self.pending_retransmissions.insert(recipient, inner);
        }
    }

    async fn handle_reply_retransmission(
        &mut self,
        recipient_tag: AnonymousSenderTag,
        timed_out_ack: Weak<PendingAcknowledgement>,
        extra_surbs_request: bool,
    ) {
        // seems we got the ack in the end
        let ack_ref = match timed_out_ack.upgrade() {
            Some(ack) => ack,
            None => {
                debug!("we received the ack for one of the reply packets as we were putting it in the retransmission queue");
                return;
            }
        };

        // if this is retransmission for obtaining additional reply surbs,
        // we can dip below the storage threshold
        let (maybe_reply_surb, _) = if extra_surbs_request {
            self.full_reply_storage
                .surbs_storage_ref()
                .get_reply_surb_ignoring_threshold(&recipient_tag)
        } else {
            self.full_reply_storage
                .surbs_storage_ref()
                .get_reply_surb(&recipient_tag)
        }
        .expect("attempted to retransmit a packet to an unknown recipient - we shouldn't have sent the original packet in the first place!");

        if let Some(reply_surb) = maybe_reply_surb {
            match self
                .message_handler
                .try_prepare_single_reply_chunk_for_sending(reply_surb, ack_ref.fragment_data())
                .await
            {
                Ok(prepared) => {
                    // drop the ack ref so that controller would not panic on `UpdateTimer` if that task
                    // got to handle the action before this function terminated (which is very much
                    // possible if `forward_messages` takes a while)
                    drop(ack_ref);

                    self.message_handler
                        .update_ack_delay(prepared.fragment_identifier, prepared.total_delay);
                    self.message_handler
                        .forward_messages(vec![prepared.into()], TransmissionLane::Retransmission)
                        .await;
                }
                Err(err) => {
                    let err = err.return_unused_surbs(
                        self.full_reply_storage.surbs_storage_ref(),
                        &recipient_tag,
                    );
                    warn!("failed to prepare message for retransmission - {err}");
                    // we buffer that packet and to try another day
                    self.buffer_pending_ack(recipient_tag, ack_ref, timed_out_ack);

                    if self.should_request_more_surbs(&recipient_tag) {
                        self.request_reply_surbs_for_queue_clearing(recipient_tag)
                            .await;
                    }
                }
            };
        } else {
            self.buffer_pending_ack(recipient_tag, ack_ref, timed_out_ack);

            if self.should_request_more_surbs(&recipient_tag) {
                self.request_reply_surbs_for_queue_clearing(recipient_tag)
                    .await;
            }
        }
    }

    // to be honest this doesn't make a lot of sense in the context of `connection_id`,
    // it should really be asked per tag
    fn handle_lane_queue_length(
        &self,
        connection_id: ConnectionId,
        response_channel: oneshot::Sender<usize>,
    ) {
        // TODO: if we ever have duplicate ids for different senders, it means our rng is super weak
        // thus I don't think we have to worry about it?
        let lane = TransmissionLane::ConnectionId(connection_id);
        for buf in self.pending_replies.values() {

            if let Some(length) = buf.lane_length(&lane) {
                if response_channel.send(length).is_err() {
                    error!("the requester for lane queue length has dropped the response channel!")
                }
                return;
            }
        }
        // make sure that if we didn't find that lane, we reply with 0
        if response_channel.send(0).is_err() {
            error!("the requester for lane queue length has dropped the response channel!")
        }
    }

    async fn handle_request(&mut self, request: ReplyControllerMessage) {
        println!("Handle request");
        match request {
            ReplyControllerMessage::RetransmitReply {
                recipient,
                timed_out_ack,
                extra_surb_request,
            } => {
                self.handle_reply_retransmission(recipient, timed_out_ack, extra_surb_request)
                    .await
            }
            ReplyControllerMessage::SendReply {
                recipient,
                message,
                lane,
                max_retransmissions,
            } => {
                self.handle_send_reply(recipient, message, lane, max_retransmissions)
                    .await
            }
            ReplyControllerMessage::SendNymHttpReply {
                recipient,
                message,
                lane,
                max_retransmissions,
            } => {
                println!("ReplyControllerMessage-SendNymHttpReply");
                self.handle_send_nym_http_reply(recipient, message, lane, max_retransmissions)
                    .await
            }
            ReplyControllerMessage::AdditionalSurbs {
                sender_tag,
                reply_surbs,
                from_surb_request,
            } => {
                self.handle_received_surbs(sender_tag, reply_surbs, from_surb_request)
                    .await
            }
            ReplyControllerMessage::LaneQueueLength {
                connection_id,
                response_channel,
            } => self.handle_lane_queue_length(connection_id, response_channel),
            ReplyControllerMessage::AdditionalSurbsRequest { recipient, amount } => {

                self.handle_surb_request(*recipient, amount).await
            }//TODO HANDLE TUTA
            ReplyControllerMessage::AdditionalAnonymousSurbsRequest { recipient,recipient_pubkey, amount } => {
                self.handle_serve_surbs_request_as_reply_anonymously_without_revealing_any_gateway(recipient, recipient_pubkey,amount,TransmissionLane::General,None).await
            }//TODO HANDLE TUTA
            ReplyControllerMessage::AnonymousServiceSURBRequest {recipient,

        anonymousServicePublicKey, }=> {
                        if cfg!(feature = "debug_requesting_authority_service")
                        {
                             println!("surb request for anonymous service");
                             
                        }
        let role=get_client_role();
        match role {
            ClientRole::NormalClient => {
                println!("Client is operating as a NormalClient. Forbidden action");//Here you should do nothing. This action is forbiddent
            }
                    ClientRole::AnonymousService => {//I should eliminate this
                        println!("AnonymousServiceSURBRequest:Client is operating as an AnonymousService but this functionality is disabled for now.");
                        
                        /*if let Some(recipient) = get_authority_address() {
                            if let Err(err) = self
                                .message_handler
                                .try_send_surbs_of_anonymous_service_to_the_authority(
                                    recipient,
                                    None,
                                    "".as_bytes().to_vec(),
                                    15,
                                    TransmissionLane::General,
                                    PacketType::Mix,
                                    None,
                                )
                                .await
                            {
                                eprintln!("Failed to send SURBs to authority: {err}");
                            }
                        } else {
                            println!("Authority address has not been initialized!");
                            // You can return early or handle it gracefully as needed
                        }*/
                    }
            ClientRole::Authority => {
                println!("ClientRole::Authority");
            self.handle_returning_surb_of_anonymous_service(recipient,anonymousServicePublicKey).await
                // Add behavior for authority here
            }
            ClientRole::OscarWildeAnonymousService=>
            {
                println!("OscarWildeAnonymousService");
            }
        }
    }
            ReplyControllerMessage::AnonymousServiceSURBUpdate { recipient,
                message,
                lane,
                max_retransmissions }=>{
                println!("AnonymousServiceSURBUpdate for anonymous service");

            }
        }
    }

    // TODO: modify this method to more accurately determine the amount of surbs it needs to request
    // it should take into consideration the average latency, sending rate and queue size.
    // it should request as many surbs as it takes to saturate its sending rate before next batch arrives
    async fn request_reply_surbs_for_queue_clearing(&mut self, target: AnonymousSenderTag) 
    {
        trace!("requesting surbs for queue clearing");

        let pending_queue_size = self
            .pending_replies
            .get(&target)
            .map(|pending_queue| pending_queue.total_size())
            .unwrap_or_default();

        let retransmission_queue = self
            .pending_retransmissions
            .get(&target)
            .map(|pending_queue| pending_queue.len())
            .unwrap_or_default();

        let min_surbs_buffer = self.config.reply_surbs.minimum_reply_surb_threshold_buffer as u32;

        let total_queue = (pending_queue_size + retransmission_queue) as u32;

        // To proactively request additional surbs, we aim to have a buffer of extra surbs in our
        // storage.
        let total_queue_with_buffer = total_queue + min_surbs_buffer;

        let request_size = min(
            self.config.reply_surbs.maximum_reply_surb_request_size,
            max(
                total_queue_with_buffer,
                self.config.reply_surbs.minimum_reply_surb_request_size,
            ),
        );

        if let Err(err) = self
            .request_additional_reply_surbs(target, request_size)
            .await
        {
            info!("{err}")
        }
    }

    async fn inspect_stale_entries(&mut self) {
        let mut to_request = Vec::new();
        let mut to_remove = Vec::new();

        let now = OffsetDateTime::now_utc();
        for (pending_reply_target, vals) in &self.pending_replies {
            if vals.is_empty() {
                continue;
            }

            let Some(last_received) = self
                .full_reply_storage
                .surbs_storage_ref()
                .surbs_last_received_at(pending_reply_target)
            else {
                error!("we have {} pending replies for {pending_reply_target}, but we somehow never received any reply surbs from them!", vals.total_size());
                to_remove.push(*pending_reply_target);
                continue;
            };

            // this should never ever happen (famous last words, eh?), but in case it DOES happen eventually
            // purge that malformed data
            let Ok(last_received_time) = OffsetDateTime::from_unix_timestamp(last_received) else {
                error!("somehow our stored timestamp ({last_received}) for surbs from {pending_reply_target} is corrupted!. Going to remove all the associated entries");
                to_remove.push(*pending_reply_target);
                continue;
            };

            let diff = now - last_received_time;
            let max_rerequest_wait = self
                .config
                .reply_surbs
                .maximum_reply_surb_rerequest_waiting_period;
            let max_drop_wait = self
                .config
                .reply_surbs
                .maximum_reply_surb_drop_waiting_period;

            if diff > max_rerequest_wait {
                if diff > max_drop_wait {
                    to_remove.push(*pending_reply_target)
                } else {
                    debug!("We haven't received any surbs in {:?} from {pending_reply_target}. Going to explicitly ask for more", diff);
                    to_request.push(*pending_reply_target);
                }
            }
        }

        for pending_reply_target in to_request {
            self.request_reply_surbs_for_queue_clearing(pending_reply_target)
                .await;
            self.full_reply_storage
                .surbs_storage_ref()
                .reset_pending_reception(&pending_reply_target)
        }
        for to_remove in to_remove {
            self.pending_replies.remove(&to_remove);
        }
    }

    async fn invalidate_old_data(&self) {
        let now = OffsetDateTime::now_utc();

        let mut to_remove_surbs = Vec::new();
        let mut to_remove_keys = Vec::new();
        for map_ref in self.full_reply_storage.surbs_storage_ref().as_raw_iter() {
            let (sender, received) = map_ref.pair();
            // TODO: handle the following edge case:
            // there's a malicious client sending us exactly one reply surb just before we should have invalidated
            // the data thus making us keep everything in memory
            // possible solution: keep timestamp PER reply surb (but that seems like an overkill)
            // but I doubt this is ever going to be a problem...
            // ...
            // However, if you're reading this message, it probably became a legit problem,
            // so I guess add timestamp per surb then? chop-chop.

            let last_received = received.surbs_last_received_at();
            // this should never ever happen (famous last words, eh?), but in case it DOES happen eventually
            // purge that malformed data
            let Ok(last_received_time) = OffsetDateTime::from_unix_timestamp(last_received) else {
                error!("somehow our stored timestamp ({last_received}) for surbs from {sender} is corrupted!. Going to remove all the associated entries");
                to_remove_surbs.push(*sender);
                continue;
            };
            let diff = now - last_received_time;

            if diff > self.config.reply_surbs.maximum_reply_surb_age {
                info!("it's been {diff:?} since we last received any reply surb from {sender}. Going to remove all stored entries...");

                to_remove_surbs.push(*sender);
            }
        }

        for map_ref in self.full_reply_storage.key_storage_ref().as_raw_iter() {
            let (digest, reply_key) = map_ref.pair();

            // this should never ever happen (famous last words, eh?), but in case it DOES happen eventually
            // purge that malformed data
            let Ok(sent_at) = OffsetDateTime::from_unix_timestamp(reply_key.sent_at_timestamp)
            else {
                error!("somehow our stored timestamp ({}) for one of our reply key is corrupted!. Going to remove all the entry", reply_key.sent_at_timestamp);
                to_remove_keys.push(*digest);
                continue;
            };

            let diff = now - sent_at;

            if diff > self.config.reply_surbs.maximum_reply_key_age {
                debug!("it's been {diff:?} since we created this reply key. it's probably never going to get used, so we're going to purge it...");
                to_remove_keys.push(*digest);
            }
        }

        for to_remove in to_remove_surbs {
            self.full_reply_storage
                .surbs_storage_ref()
                .remove(&to_remove);
        }

        for to_remove in to_remove_keys {
            self.full_reply_storage.key_storage().remove(to_remove)
        }
    }

    // #[cfg(not(target_arch = "wasm32"))]
    // async fn log_status(&self) {
    //     todo!()
    // }

    pub(crate) async fn run(&mut self) {
        debug!("Started ReplyController with graceful shutdown support");

        let mut shutdown = self.task_client.fork("select");

        let polling_rate = Duration::from_secs(5);
        let mut stale_inspection = new_interval_stream(polling_rate);

        // this is in the order of hours/days so we don't have to poll it that often
        let polling_rate =
            Duration::from_secs(self.config.reply_surbs.maximum_reply_surb_age.as_secs() / 10);
        let mut invalidation_inspection = new_interval_stream(polling_rate);

        while !shutdown.is_shutdown() {
            tokio::select! {
                biased;
                _ = shutdown.recv() => {
                    log::trace!("ReplyController: Received shutdown");
                },
                req = self.request_receiver.next() => match req {
                    Some(req) => self.handle_request(req).await,
                    None => {
                        log::trace!("ReplyController: Stopping since channel closed");
                        break;
                    }
                },
                _ = stale_inspection.next() => {
                    self.inspect_stale_entries().await
                },
                _ = invalidation_inspection.next() => {
                    self.invalidate_old_data().await
                }
            }
        }
        assert!(shutdown.is_shutdown_poll());
        log::debug!("ReplyController: Exiting");
    }
}
