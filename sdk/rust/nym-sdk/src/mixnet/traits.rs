// Copyright 2023 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: Apache-2.0

use crate::mixnet::{AnonymousSenderTag, IncludedSurbs, Recipient};
use crate::Result;
use async_trait::async_trait;
use nym_client_core::client::inbound_messages::InputMessage;
use nym_sphinx::params::PacketType;
use nym_sphinx::anonymous_replies::{ReplySurb};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519PrivateKey, EphemeralSecret};
use rand::seq::SliceRandom;

use nym_task::connections::TransmissionLane;
use nym_client_core::client::real_messages_control::message_handler::{
    get_authority_addresses, AnonymousServiceRequest
};
// defined to guarantee common interface regardless of whether you're using the full client
// or just the sending handler
#[async_trait]
pub trait MixnetMessageSender {
    fn packet_type(&self) -> Option<PacketType> {
        None
    }

    /// Sends a [`InputMessage`] to the mixnet. This is the most low-level sending function, for
    /// full customization.
    async fn send(&self, message: InputMessage) -> Result<()>;

    /// Sends data to the supplied Nym address with the default surb behaviour.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use nym_sdk::mixnet::{self, MixnetMessageSender};
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let address = "foobar";
    ///     let recipient = mixnet::Recipient::try_from_base58_string(address).unwrap();
    ///     let mut client = mixnet::MixnetClient::connect_new().await.unwrap();
    ///     client.send_plain_message(recipient, "hi").await.unwrap();
    /// }
    /// ```
    async fn send_plain_message<M>(&self, address: Recipient, message: M) -> Result<()>
    where
        M: AsRef<[u8]> + Send,
    {
        self.send_message(address, message, IncludedSurbs::default())
            .await
    }
//FLOOD SOMEONE WITH SURBS, just for testing purposes to see if the other client crashes
async fn flood_someone_with_surbs<M>(
    &self,
    address: Recipient,
    message: M,
) -> Result<()>
where
    M: AsRef<[u8]> + Send,
{
    self.send_flood_message(address, message).await
}
async fn send_plain_message_with_surbs<M>(
    &self,
    address: Recipient,
    message: M,
    surbs: IncludedSurbs,
) -> Result<()>
where
    M: AsRef<[u8]> + Send,
{
    self.send_message(address, message, surbs).await
}
    async fn request_surbs_for_a_pk<M>(&self, address: Recipient, message: M) -> Result<()>
    where
        M: AsRef<[u8]> + Send,
    {
        self.send_message(address, message, IncludedSurbs::default())
            .await
    }
    /// Sends bytes to the supplied Nym address. There is the option to specify the number of
    /// reply-SURBs to include.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use nym_sdk::mixnet::{self, MixnetMessageSender};
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let address = "foobar";
    ///     let recipient = mixnet::Recipient::try_from_base58_string(address).unwrap();
    ///     let mut client = mixnet::MixnetClient::connect_new().await.unwrap();
    ///     let surbs = mixnet::IncludedSurbs::default();
    ///     client.send_message(recipient, "hi".to_owned().into_bytes(), surbs).await.unwrap();
    /// }
    /// ```
    //FLOOD SOMEONE WITH SURBS, just for testing purposes to see if the other client crashes

   async fn send_flood_message<M>(
    &self,
    address: Recipient,
    message: M,
) -> Result<()>
where
    M: AsRef<[u8]> + Send,
{
    let lane = TransmissionLane::General;

        let input_msg = InputMessage::new_flood(
            address,
            message.as_ref().to_vec(),
            300,
            lane,
            self.packet_type(),
        );

        // propagate the result to the caller
        self.send(input_msg).await
}


    async fn send_message<M>(
        &self,
        address: Recipient,
        message: M,
        surbs: IncludedSurbs,
    ) -> Result<()>
    where
        M: AsRef<[u8]> + Send,
    {
        let lane = TransmissionLane::General;
        let input_msg = match surbs {
           // println!("matched surbs");//edo tha stilis surbs
            IncludedSurbs::Amount(surbs) => InputMessage::new_anonymous(
                address,
                message.as_ref().to_vec(),
                surbs,
                lane,
                self.packet_type(),
            ),//edo den tha stilis surbs
            IncludedSurbs::ExposeSelfAddress => InputMessage::new_regular(
                address,
                message.as_ref().to_vec(),
                lane,
                self.packet_type(),
            ),
        };
        self.send(input_msg).await
    }
//This function is for a client to request anonymous service surbs. It should communicate with authroity. for now we let the address like this
/// Requests SURBs (Single-Use Reply Blocks) for communication with an anonymous service.
///
/// # Description
/// This function finds the N closest authority nodes to the provided anonymous service public key.
/// From those closest nodes, it randomly selects one authority node to send a SURB request to.
/// This enables the client to establish a secure anonymous channel via the selected authority.
///
/// # Parameters
/// - `publicKeyOfAnonymousService`: The Ed25519 public key of the anonymous service.
/// - `message`: The payload message to be sent to the authority for SURB generation.
/// - `surbs`: The number of SURBs to request (or configuration of SURB inclusion).
///
/// # Returns
/// - `Result<()>`: Returns `Ok(())` if the message was successfully sent, or an error otherwise.
///
/// # Debugging
/// - Prints the closest authorities found
/// - Prints which authority was randomly selected
/// - Prints when the request is being sent
///
async fn request_anonymous_service_surbs(
    &self,
    publicKeyOfAnonymousService: nym_crypto::asymmetric::ed25519::PublicKey,
    surbs: IncludedSurbs,
    isItOscarWilde :bool,
) -> Result<()>
{
    let lane: TransmissionLane = TransmissionLane::General;

    // Validate surbs mode: ExposeSelfAddress is forbidden
    let reply_surbs = match surbs {
        IncludedSurbs::Amount(n) => n,
        IncludedSurbs::ExposeSelfAddress => {
            return Err(crate::Error::new_unsupported(
                "IncludedSurbs::ExposeSelfAddress is not allowed in this context",
            ));
        }
    };

    // 1. Find the N closest authorities to the provided public key
    let closest_authorities = get_authority_addresses(&publicKeyOfAnonymousService);

    println!(
        "[DEBUG] Found {} closest authorities for key {:?}",
        closest_authorities.len(),
        publicKeyOfAnonymousService
    );

    // Print debug list of closest authorities
    for (i, addr) in closest_authorities.iter().enumerate() {
        println!("[DEBUG] Closest [{}]: {:?}", i + 1, addr);
    }

    // 2. Ensure there are available authorities to use
    if closest_authorities.is_empty() {
        eprintln!("[ERROR] No authority nodes available for SURB request");
        return Err(crate::Error::new_unsupported(
            "No authority nodes available for SURB request",
        ));
    }

    // 3. Pick a random authority from the closest nodes
    let chosen_authority = {
        use rand::seq::SliceRandom;
        let mut rng = rand::thread_rng();
        closest_authorities
            .choose(&mut rng)
            .expect("closest_authorities should not be empty")
            .clone()
    };


    println!(
        "[DEBUG] Randomly selected authority for SURB request: {:?}",
        chosen_authority
    );

    // 4. Build the input message for the request
    let input_msg = InputMessage::new_anonymous_service_request_surbs_to_communicate_with(
        chosen_authority,
        publicKeyOfAnonymousService,
        reply_surbs,
        lane,
        self.packet_type(),
        isItOscarWilde,
    );

    println!(
        "[DEBUG] Sending SURB request to chosen authority with {} reply surbs...",
        reply_surbs
    );

    // 5. Send the message via mixnet
    self.send(input_msg).await
}


    async fn serve_surb_request_by_initializing_a_rendevouz_point(
        &self,
        recipient: AnonymousSenderTag,
        x25519_pubkey: X25519PublicKey,
        amount: usize,
    ) -> Result<()>
    {
        let lane: TransmissionLane = TransmissionLane::General;
        println!("Serving request.");
        let input_msg=InputMessage::ServeSurbsRequestWithoutKnowingTheRecipientsGateway { recipient: (recipient), x25519_pubkey: x25519_pubkey,amount: (amount),max_retransmissions: (None),lane: (lane)};

        self.send(input_msg).await
    }
/// Sends SURBs (Single-Use Reply Blocks) to an authority or specific recipient.
///
/// # Behavior
/// - If `target_recipient` is provided (`Some`), the SURBs are sent only to that recipient.
/// - If `target_recipient` is `None`, the SURBs are sent to the N closest authority nodes
///   determined by `get_authority_addresses()`.
///
/// # Arguments
/// * `anonymousServiceTag` - Created from the public key of the anonymous service.
/// * `keypair` - Used to sign the SURBs (private key) and identify sender (public key).
/// * `message` - Payload message; currently unused but can carry metadata.
/// * `surbs` - Defines the number of SURBs or exposes address (not allowed here).
///
async fn share_anonymous_service_surbs<M>(
    &self,
    anonymousServiceTag: AnonymousSenderTag,
    keypair: nym_crypto::asymmetric::ed25519::KeyPair,
    target_recipient: Option<Recipient>,
    message: M,
    surbs: IncludedSurbs,
) -> Result<()>
where
    M: AsRef<[u8]> + Send,
{
    let lane: TransmissionLane = TransmissionLane::General;

    // Handle ExposeSelfAddress case
    let reply_surbs = match surbs {
        IncludedSurbs::Amount(n) => n,
        IncludedSurbs::ExposeSelfAddress => {
            return Err(crate::Error::new_unsupported(
                "IncludedSurbs::ExposeSelfAddress is not allowed in this context",
            ));
        }
    };

    // If recipient is provided, send only to that address
    if let Some(recipient) = target_recipient {
        println!("[DEBUG] Sending SURBs only to specified recipient: {:?}", recipient);

        let input_msg = InputMessage::post_surbs_of_anonymous_service(
            recipient,
            keypair.clone(),
            anonymousServiceTag,
            message.as_ref().to_vec(),
            reply_surbs,
            lane,
            self.packet_type(),
        );

        self.send(input_msg).await?;
        return Ok(());
    }

    // Otherwise, send to closest authority addresses
    let authority_addresses = get_authority_addresses(&keypair.public_key());

    if authority_addresses.is_empty() {
        return Err(crate::Error::new_unsupported(
            "No authority nodes available to send SURBs",
        ));
    }

    println!(
        "[DEBUG] Sending SURBs to {} closest authority addresses",
        authority_addresses.len()
    );

    for address in authority_addresses {
        println!("[DEBUG] Sending SURBs to authority: {:?}", address);

        let input_msg = InputMessage::post_surbs_of_anonymous_service(
            address,
            keypair.clone(),
            anonymousServiceTag,
            message.as_ref().to_vec(),
            reply_surbs,
            lane,
            self.packet_type(),
        );

        self.send(input_msg).await?;
    }

    Ok(())
}
//
async fn share_oscar_wilde_anonymous_service_anonymous_service_surbs(
    &self,
    keypair: nym_crypto::asymmetric::ed25519::KeyPair,
    surbs: IncludedSurbs,
) -> Result<()>
{
    let lane: TransmissionLane = TransmissionLane::General;

    // Handle ExposeSelfAddress case
    let reply_surbs = match surbs {
        IncludedSurbs::Amount(n) => n,
        IncludedSurbs::ExposeSelfAddress => {
            return Err(crate::Error::new_unsupported(
                "IncludedSurbs::ExposeSelfAddress is not allowed in this context",
            ));
        }
    };
    let input_msg: InputMessage=InputMessage::OscarWildeAnonymousServicePostSurb { reply_surbs: (reply_surbs), lane: (lane), max_retransmissions: (None) };
        self.send(input_msg).await;
        return Ok(());
    }
async fn share_oscar_wilde_anonymous_service_anonymous_service_surbs_with_a_specific_node(
    &self,
    surbs: IncludedSurbs,
    target: Recipient,
) -> Result<()>
{
    let lane: TransmissionLane = TransmissionLane::General;

    // Handle ExposeSelfAddress case
    let reply_surbs = match surbs {
        IncludedSurbs::Amount(n) => n,
        IncludedSurbs::ExposeSelfAddress => {
            return Err(crate::Error::new_unsupported(
                "IncludedSurbs::ExposeSelfAddress is not allowed in this context",
            ));
        }
    };
    let input_msg: InputMessage=InputMessage::OscarWildeAnonymousServicePostSurbToASpecificNode { reply_surbs: (reply_surbs), target: (target), lane: (lane), max_retransmissions: (None) };
        self.send(input_msg).await;
        return Ok(());
    }
    /// Sends reply data to the supplied anonymous recipient.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use nym_sdk::mixnet::{self, MixnetMessageSender};
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let mut client = mixnet::MixnetClient::connect_new().await.unwrap();
    ///     // note: the tag is something you would have received from a remote client sending you surbs!
    ///     let tag = mixnet::AnonymousSenderTag::try_from_base58_string("foobar").unwrap();
    ///     client.send_reply(tag, b"hi").await.unwrap();
    /// }
    /// ```
    async fn send_reply<M>(&self, recipient_tag: AnonymousSenderTag, message: M) -> Result<()>
    where
        M: AsRef<[u8]> + Send,
    {

        let lane = TransmissionLane::General;
        let input_msg = InputMessage::new_reply(
            recipient_tag,
            message.as_ref().to_vec(),
            lane,
            self.packet_type(),
        );
        println!("Sending reply with tag {}",recipient_tag);
        self.send(input_msg).await
    }
    async fn send_reply_to_pk<M>(&self, recipient_tag: AnonymousSenderTag, message: M) -> Result<()>
    where
        M: AsRef<[u8]> + Send,
    {
        let lane = TransmissionLane::General;
        let input_msg = InputMessage::new_reply(
            recipient_tag,
            message.as_ref().to_vec(),
            lane,
            self.packet_type(),
        );
        self.send(input_msg).await
    }

    async fn save_received_surbs(&self, sender_tag: AnonymousSenderTag, reply_surbs: Vec<ReplySurb>,from_surb_request: bool) -> Result<()>
    {
        let input_msg = InputMessage::AdditionalSurbs { sender_tag: (sender_tag), reply_surbs: (reply_surbs), from_surb_request: (from_surb_request),lane: TransmissionLane::General,max_retransmissions: None};
        self.send(input_msg).await
    }

    /*
        AskForOscarWildeSecretsToDecryptSurbs {
    publicKeyOfAnonymousService: nym_crypto::asymmetric::ed25519::PublicKey,
    lane: TransmissionLane,
    max_retransmissions: Option<u32>,
},

     */
    async fn ask_for_oscar_wilde_secrets_to_decrypt_surbs(&self, publicKeyOfAnonymousService: nym_crypto::asymmetric::ed25519::PublicKey) -> Result<()>
    {
        let input_msg = InputMessage::AskForOscarWildeSecretsToDecryptSurbs { publicKeyOfAnonymousService: (publicKeyOfAnonymousService), lane: (TransmissionLane::General), max_retransmissions: (None)};
        self.send(input_msg).await
    }
    //The difference with the regular reply, is that on the first communication i sends and some surbs. These surbs can be then used for requesting additional SURBs
    async fn send_nym_http_reply<M>(&self, recipient_tag: AnonymousSenderTag, message: M) -> Result<()>
    where
        M: AsRef<[u8]> + Send,
    {

        let lane = TransmissionLane::General;
        let input_msg = InputMessage::new_nym_http_reply
    (
            recipient_tag,
            message.as_ref().to_vec(),
            lane,
            self.packet_type(),
        );
        println!("Sending reply with tag {}",recipient_tag);
        self.send(input_msg).await
    }

}
