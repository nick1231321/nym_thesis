// Copyright 2021-2023 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: Apache-2.0

use crate::client::inbound_messages::{InputMessage, InputMessageReceiver};
use crate::client::real_messages_control::message_handler::*;
use crate::client::real_messages_control::real_traffic_stream::RealMessage;
use crate::client::replies::reply_controller::ReplyControllerSender;
use log::*;
use nym_sphinx::anonymous_replies::{ReplySurb};
use nym_sphinx::addressing::clients::Recipient;
use nym_sphinx::anonymous_replies::requests::AnonymousSenderTag;
use nym_sphinx::forwarding::packet::MixPacket;
use nym_sphinx::params::PacketType;
use nym_task::connections::TransmissionLane;
use nym_task::TaskClient;
use rand::{CryptoRng, Rng};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519PrivateKey, EphemeralSecret};

/// Module responsible for dealing with the received messages: splitting them, creating acknowledgements,
/// putting everything into sphinx packets, etc.
/// It also makes an initial sending attempt for said messages.
pub(super) struct InputMessageListener<R>
where
    R: CryptoRng + Rng,
{
    input_receiver: InputMessageReceiver,
    message_handler: MessageHandler<R>,
    reply_controller_sender: ReplyControllerSender,
    task_client: TaskClient,
}

impl<R> InputMessageListener<R>
where
    R: CryptoRng + Rng,
{
    // at this point I'm not entirely sure how to deal with this warning without
    // some considerable refactoring
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        input_receiver: InputMessageReceiver,
        message_handler: MessageHandler<R>,
        reply_controller_sender: ReplyControllerSender,
        task_client: TaskClient,
    ) -> Self {
        InputMessageListener {
            input_receiver,
            message_handler,
            reply_controller_sender,
            task_client,
        }
    }

    async fn handle_premade_packets(&mut self, packets: Vec<MixPacket>, lane: TransmissionLane) {
        self.message_handler
            .send_premade_mix_packets(
                packets
                    .into_iter()
                    .map(|p| RealMessage::new(p, None))
                    .collect(),
                lane,
            )
            .await
    }

    async fn handle_reply(
        &mut self,
        recipient_tag: AnonymousSenderTag,
        data: Vec<u8>,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {
        // offload reply handling to the dedicated task
        if let Err(err) =
            self.reply_controller_sender
                .send_reply(recipient_tag, data, lane, max_retransmissions)
        {
            if !self.task_client.is_shutdown_poll() {
                error!("failed to send a reply - {err}");
            }
        }
    }
    async fn handle_nym_http_reply(
        &mut self,
        recipient_tag: AnonymousSenderTag,
        data: Vec<u8>,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {
        println!("sending nym http reply");
        // offload reply handling to the dedicated task
        if let Err(err) =
            self.reply_controller_sender
                .send_nym_http_reply(recipient_tag, data, lane, max_retransmissions)
        {
            if !self.task_client.is_shutdown_poll() {
                error!("failed to send a reply - {err}");
            }
        }
    }
    async fn serve_anonymous_surb_request_without_knowing_the_receipients_gateway(
        &mut self,
        recipient: AnonymousSenderTag,
        recipient_pubkey: X25519PublicKey,
        amount: usize,
    ) {
        println!("serve_anonymous_surb_request_without_knowing_the_receipients_gateway");
        // offload reply handling to the dedicated task
        if let Err(err) =
            self.reply_controller_sender
                .serve_surbs_request_without_knowing_the_recepients_gateway(recipient, recipient_pubkey,amount)
        {
            if !self.task_client.is_shutdown_poll() {
                error!("failed to send a reply - {err}");
            }
        }
    }
    async fn save_additional_surbs(
        &mut self,
        sender_tag: AnonymousSenderTag,
        reply_surbs: Vec<ReplySurb>,
        from_surb_request: bool,
    ) {
        println!("save_additional_surbs");
        // offload reply handling to the dedicated task
        if let Err(err) =
            self.reply_controller_sender
                .send_additional_surbs(sender_tag, reply_surbs, from_surb_request)
        {
            if !self.task_client.is_shutdown_poll() {
                error!("failed to send a reply - {err}");
            }
        }
    }
    async fn handle_plain_message(
        &mut self,
        recipient: Recipient,
        content: Vec<u8>,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) {
        if let Err(err) = self
            .message_handler
            .try_send_plain_message(recipient, content, lane, packet_type, max_retransmissions)
            .await
        {
            warn!("failed to send a plain message - {err}")
        }
    }
async fn request_oscar_wilde_secrets(
        &mut self,
        publicKeyOfAnonymousService: nym_crypto::asymmetric::ed25519::PublicKey,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {
            if let Err(err) = self
                .message_handler
                .try_retrieve_oscar_wilde_secrets(
                    &publicKeyOfAnonymousService,
                    lane,
                    max_retransmissions,
                )
                .await
            {
                warn!("failed to send a repliable message - {err}")
            }
        }
  async fn request_anonymous_service_surbs(
        &mut self,
        recipient: Recipient,
        publicKeyOfAnonymousService: nym_crypto::asymmetric::ed25519::PublicKey,
        oscarWildeType: bool,
        reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) {
        if !oscarWildeType
        {
            if let Err(err) = self
                .message_handler
                .try_send_message_with_reply_surbs_to_request_anonymous_service_surbs(
                    recipient,
                    &publicKeyOfAnonymousService,
                    reply_surbs,
                    lane,
                    packet_type,
                    max_retransmissions,
                )
                .await
            {
                warn!("failed to send a repliable message - {err}")
            }
        }
        else
        {

           
       if let Err(err) = self
                .message_handler
                .try_send_message_with_reply_surbs_to_request_oscar_wilde_descriptor_and_encrypted_surbs(
                    recipient,
                    &publicKeyOfAnonymousService,
                    reply_surbs,
                    lane,
                    packet_type,
                    max_retransmissions,
                )
                .await
            {
                warn!("failed to send a repliable message - {err}")
            }
        }
    }
    
  async fn handle_flood_message(
        &mut self,
        recipient: Recipient,
        content: Vec<u8>,
        reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) {
        if let Err(err) = self
            .message_handler
            .try_flood_with_reply_surbs(
                recipient,
                content,
                reply_surbs,
                lane,
                packet_type,
                max_retransmissions,
            )
            .await
        {
            warn!("failed to send a repliable message - {err}")
        }
    }
    async fn handle_repliable_message(
        &mut self,
        recipient: Recipient,
        content: Vec<u8>,
        reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) {
        println!("sending anon packet");
        if let Err(err) = self
            .message_handler
            .try_send_message_with_reply_surbs(
                recipient,
                content,
                reply_surbs,
                lane,
                packet_type,
                max_retransmissions,
            )
            .await
        {
            warn!("failed to send a repliable message - {err}")
        }
    }
    //This is going to POST some SURBs to the authority, with their MAC signed with the anonymous service key
    async fn handle_sending_message_with_surb_with_mac(
        &mut self,
        recipient: Recipient,
        keypair: nym_crypto::asymmetric::ed25519::KeyPair,
        content: Vec<u8>,
        reply_surbs: u32,
        lane: TransmissionLane,
        packet_type: PacketType,
        max_retransmissions: Option<u32>,
    ) {
        if let Err(err) = self
            .message_handler
            .try_send_surbs_of_anonymous_service_to_the_authority(
                recipient,
                Some(keypair),
                content,
                reply_surbs,
                lane,
                packet_type,
                max_retransmissions,
            )
            .await
        {
            warn!("failed to send a repliable message - {err}")
        }
    }
    //

        async fn handle_posting_descriptors_of_oscar_wilde_anonymous_service(
        &mut self,
        reply_surbs: u32,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {
        if let Err(err) = self
            .message_handler
            .try_publish_oscar_wilde_descriptor_and_signed_surbs_to_the_authority(
                reply_surbs,
                lane,
                max_retransmissions,
            )
            .await
        {
            warn!("failed to send a repliable message - {err}")
        }
    }
        async fn handle_posting_extra_surbs_of_oscar_wilde_anonymous_service(
        &mut self,
        reply_surbs: u32,
        target: Recipient,
        lane: TransmissionLane,
        max_retransmissions: Option<u32>,
    ) {
        if let Err(err) = self
            .message_handler
            .try_replenish__encypted_signed_surbs_storage_of_a_specific_authority(
                reply_surbs,
                target,
                lane,
                max_retransmissions,
            )
            .await
        {
            warn!("failed to send a repliable message - {err}")
        }
    }
    async fn on_input_message(&mut self, msg: InputMessage) {
        match msg {
            InputMessage::Regular {
                recipient,
                data,
                lane,
                max_retransmissions,
            } => {
                self.handle_plain_message(
                    recipient,
                    data,
                    lane,
                    PacketType::Mix,
                    max_retransmissions,
                )
                .await
            }
            
                        InputMessage::Flood {
                recipient,
                data,
                reply_surbs,
                lane,
                max_retransmissions,
            } => {
                self.handle_flood_message(
                    recipient,
                    data,
                    reply_surbs,
                    lane,
                    PacketType::Mix,
                    max_retransmissions,
                )
                .await
            }
            InputMessage::Anonymous {
                recipient,
                data,
                reply_surbs,
                lane,
                max_retransmissions,
            } => {
                self.handle_repliable_message(
                    recipient,
                    data,
                    reply_surbs,
                    lane,
                    PacketType::Mix,
                    max_retransmissions,
                )
                .await
            }
            InputMessage::Reply {
                recipient_tag,
                data,
                lane,
                max_retransmissions,
            } => {
                
                self.handle_reply(recipient_tag, data, lane, max_retransmissions)
                    .await;
            }
            InputMessage::NYMHTTPReply {
                recipient_tag,
                data,
                lane,
                max_retransmissions,
            } => {
                
                println!("InputMessage::NYMHTTPReply");
                self.handle_nym_http_reply(recipient_tag, data, lane, max_retransmissions)
                    .await;
            }
            InputMessage::ServeSurbsRequestWithoutKnowingTheRecipientsGateway {
                recipient,
                x25519_pubkey,
                amount,
                max_retransmissions,//Maybe I can remove these two fields
                lane,
            } => {
                
      
                println!("InputMessage::ServeSurbsRequestWithoutKnowingTheRecipientsGateway");
                self.serve_anonymous_surb_request_without_knowing_the_receipients_gateway(recipient,x25519_pubkey, amount)
                    .await;
            }
            InputMessage::AdditionalSurbs {
                sender_tag,
                reply_surbs,
                from_surb_request,//Maybe I can remove these two fields
                lane,
                max_retransmissions,
            } => {
                
      
                println!("InputMessage::AdditionalSurbs");
                self.save_additional_surbs(sender_tag, reply_surbs, from_surb_request).await;
            }
            /*
            InputMessage::AskForOscarWildeSecretsToDecryptSurbs
             */
            //This is before sent
            InputMessage::AskForOscarWildeSecretsToDecryptSurbs {
                publicKeyOfAnonymousService,
                lane,
                max_retransmissions,
            } => {
                

                self.request_oscar_wilde_secrets(publicKeyOfAnonymousService, lane, max_retransmissions).await;
            }
            InputMessage::AnonymousServiceGetSurb {
                recipient,
                publicKeyOfAnonymousService,
                oscarWildeType,
                reply_surbs,
                lane,
                max_retransmissions,
            } => {

                    self.request_anonymous_service_surbs(
                    recipient,
                    publicKeyOfAnonymousService,
                    oscarWildeType,
                    reply_surbs,
                    lane,
                    PacketType::Mix,
                    max_retransmissions,
                )
                .await

            }
                InputMessage::AnonymousServicePostSurb {
                recipient,
                keypair,
                data,
                reply_surbs,
                lane,
                max_retransmissions,
            } => {
                    self.handle_sending_message_with_surb_with_mac(recipient,keypair,data,reply_surbs,lane,PacketType::Mix,max_retransmissions).await
            }
                InputMessage::OscarWildeAnonymousServicePostSurb {
                reply_surbs,
                lane,
                max_retransmissions,
            } => {
                    self.handle_posting_descriptors_of_oscar_wilde_anonymous_service(reply_surbs,lane,max_retransmissions).await
            }
                InputMessage::OscarWildeAnonymousServicePostSurbToASpecificNode {
                reply_surbs,
                target,
                lane,
                max_retransmissions,
            } => {
                    self.handle_posting_extra_surbs_of_oscar_wilde_anonymous_service(reply_surbs,target,lane,max_retransmissions).await
            }
            InputMessage::Premade { msgs, lane } => self.handle_premade_packets(msgs, lane).await,
            InputMessage::MessageWrapper {
                message,
                packet_type,
            } => match *message {
                InputMessage::Regular {
                    recipient,
                    data,
                    lane,
                    max_retransmissions,
                } => {
                    self.handle_plain_message(
                        recipient,
                        data,
                        lane,
                        packet_type,
                        max_retransmissions,
                    )
                    .await
                }
                InputMessage::Anonymous {
                    recipient,
                    data,
                    reply_surbs,
                    lane,
                    max_retransmissions,
                } => {

                    self.handle_repliable_message(
                        recipient,
                        data,
                        reply_surbs,
                        lane,
                        packet_type,
                        max_retransmissions,
                    )
                    .await
                }
                InputMessage::AskForOscarWildeSecretsToDecryptSurbs {
                            publicKeyOfAnonymousService,
                            lane,
                            max_retransmissions,
                        } => {
                            
                
                            println!("InputMessage::AskForOscarWildeSecretsToDecryptSurbs unimplemented");
                        }
                 InputMessage::ServeSurbsRequestWithoutKnowingTheRecipientsGateway {
                    recipient,
                    x25519_pubkey,
                    amount,
                    lane,
                    max_retransmissions,
                } => {

                    println!("InputMessage::ServeSurbsRequestWithoutKnowingTheRecipientsGateway. I do not know what to do");
                }//
                                InputMessage::OscarWildeAnonymousServicePostSurb {
                reply_surbs,
                lane,
                max_retransmissions,
            } => {
                    println!("InputMessage::OscarWildeAnonymousServicePostSurb. I do not know what to do");
            }
                                InputMessage::OscarWildeAnonymousServicePostSurbToASpecificNode {
                reply_surbs,
                target,
                lane,
                max_retransmissions,
            } => {
                    println!("InputMessage::OscarWildeAnonymousServicePostSurbToASpecificNode. I do not know what to do");
            }
                            InputMessage::AdditionalSurbs {
                sender_tag,
                reply_surbs,
                from_surb_request,//Maybe I can remove these two fields
                lane,
                max_retransmissions,
            } => {
                
      
                println!("InputMessage::AdditionalSurbs IDK what to do.");
              
            }
                
                   InputMessage::NYMHTTPReply {
                recipient_tag,
                data,
                lane,
                max_retransmissions,
            } => {
                
                println!("NYMHTTPReply Unimplemented functionality.");
            }
                InputMessage::Reply {
                    recipient_tag,
                    data,
                    lane,
                    max_retransmissions,
                } => {

                    self.handle_reply(recipient_tag, data, lane, max_retransmissions)
                        .await;
                }
                                        InputMessage::Flood {
                recipient,
                data,
                reply_surbs,
                lane,
                max_retransmissions,
            } => {
                self.handle_flood_message(
                    recipient,
                    data,
                    reply_surbs,
                    lane,
                    PacketType::Mix,
                    max_retransmissions,
                )
                .await
            }
                InputMessage::Premade { msgs, lane } => {

                    self.handle_premade_packets(msgs, lane).await
                }//In unimplemented functionality, I id not kn what i had to do here?
                InputMessage::AnonymousServiceGetSurb {    recipient,
                publicKeyOfAnonymousService,
                oscarWildeType,
                reply_surbs,
                lane,
                max_retransmissions,} => {
                    println!("AnonymousServiceGetSurb Unimplemented functionality");
                   // self.handle_premade_packets(msgs, lane).await
                }
                InputMessage::AnonymousServicePostSurb {
                recipient,
                keypair,
                data,
                reply_surbs,
                lane,
                max_retransmissions,
            } => {
                    println!("AnonymousServicePostSurb Unimplemented functionality");
                }
                // MessageWrappers can't be nested
                InputMessage::MessageWrapper { .. } => unimplemented!(),
            },
        };
    }

    pub(super) async fn run(&mut self) {
        debug!("Started InputMessageListener with graceful shutdown support");

        while !self.task_client.is_shutdown() {
            tokio::select! {
                input_msg = self.input_receiver.recv() => match input_msg {
                    Some(input_msg) => {
                        self.on_input_message(input_msg).await;
                    },
                    None => {
                        log::trace!("InputMessageListener: Stopping since channel closed");
                        break;
                    }
                },
                _ = self.task_client.recv() => {
                    log::trace!("InputMessageListener: Received shutdown");
                }
            }
        }
        self.task_client.recv_timeout().await;
        log::debug!("InputMessageListener: Exiting");
    }
}
