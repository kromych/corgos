// CorgOS no_std source subset. Changes are recorded in tools/matrix-no-std.patch.
// Copyright 2026 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Implementation of a [hybrid public encryption scheme].
//!
//! [hybrid public encryption scheme]: https://www.rfc-editor.org/rfc/rfc9180.html
//!
//! # Examples
//!
//! ```
//! use vodozemac::hpke::*;
//!
//! let plaintext = b"It's a secret to everybody";
//!
//! let alice = HpkeSenderChannel::new();
//! let bob = HpkeRecipientChannel::new();
//!
//! let SenderCreationResult { channel: mut alice, message } = alice
//!     .establish_channel(bob.public_key(), plaintext, &[])?;
//!
//! let RecipientCreationResult { channel: mut bob, message } = bob.establish_channel(&message, &[])?;
//!
//! assert_eq!(
//!     message, plaintext,
//!     "The decrypted plaintext should match our initial plaintext"
//! );
//!
//! // Now we need to establish communication in the other direction, Bob
//! // needs to encrypt and send an initial reply to Alice.
//!
//! let plaintext = b"Not a secret to me!";
//!
//! let BidirectionalCreationResult { channel: mut bob, message } = bob.establish_bidirectional_channel(plaintext, &[]);
//! let BidirectionalCreationResult { channel: mut alice, message } = alice.establish_bidirectional_channel(&message, &[])?;
//!
//! assert_eq!(message, plaintext);
//!
//! // We now exchange the check code out-of-band and compare it.
//! if alice.check_code() != bob.check_code() {
//!     panic!("The check code must match; possible active MITM attack in progress");
//! }
//!
//! let message = bob.seal(b"Another plaintext", &[]);
//! let decrypted = alice.open(&message, &[])?;
//!
//! assert_eq!(decrypted, b"Another plaintext");
//! # Ok::<(), anyhow::Error>(())
//! ```

mod check_code;
mod error;
mod messages;
mod recipient;
mod response_context;
mod sender;

pub use check_code::*;
pub use error::*;
use alloc::vec::Vec;
use alloc::string::String;
use hpke::{
    aead::{AeadCtxR, AeadCtxS, ChaCha20Poly1305},
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};
pub use messages::*;
pub use recipient::*;
use response_context::CreateResponseContext;
pub use sender::*;

use crate::Curve25519PublicKey;

const MATRIX_QR_LOGIN_INFO_PREFIX: &str = "MATRIX_QR_CODE_LOGIN";

type Kem = X25519HkdfSha256;
type Aead = ChaCha20Poly1305;
type Kdf = HkdfSha256;

type SenderContext = AeadCtxS<Aead, Kdf, Kem>;
type RecipientContext = AeadCtxR<Aead, Kdf, Kem>;
type SenderResponseContext = AeadCtxR<Aead, Kdf, Kem>;
type RecipientResponseContext = AeadCtxS<Aead, Kdf, Kem>;

/// The possible device roles for an HPKE channel, indicating whether the
/// device is initiating the channel or receiving/responding as the other side
/// of the initiation.
enum Role {
    /// The role representing the side that sent the initial message.
    Sender {
        /// The established HPKE sender context.
        sender_context: SenderContext,
        /// The HPKE response context enabling the sender to receive messages
        /// from the recipient.
        response_context: SenderResponseContext,
    },
    /// The role representing the side that received the initial message and
    /// sent the initial response.
    Recipient {
        /// The established HPKE recipient context.
        sender_context: RecipientContext,
        /// The HPKE response context enabling the recipient to send messages
        /// to the sender.
        response_context: RecipientResponseContext,
    },
}

impl core::fmt::Debug for Role {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Role::Sender { .. } => f.write_str("Sender"),
            Role::Recipient { .. } => f.write_str("Recipient"),
        }
    }
}

impl Role {
    /// Construct the info used to export the check code from the HPKE context.
    ///
    /// As defined in [MSC4388], this is the byte concatenation
    /// `"{app_info}_CHECKCODE" || Gp || Sp`, where `Gp` and `Sp` are the raw
    /// Curve25519 public keys of Device G (the recipient) and Device S (the
    /// sender).
    ///
    /// [MSC4388]: https://github.com/matrix-org/matrix-spec-proposals/pull/4388
    fn check_code_info(
        &self,
        app_info: &str,
        our_public_key: Curve25519PublicKey,
        their_public_key: Curve25519PublicKey,
    ) -> Vec<u8> {
        let (g_public_key, s_public_key) = match self {
            // We are Device G. Gp = our_public_key, Sp = their_public_key.
            Role::Recipient { .. } => (our_public_key, their_public_key),
            // We are Device S. Gp = their_public_key, Sp = our_public_key.
            Role::Sender { .. } => (their_public_key, our_public_key),
        };

        [
            app_info.as_bytes(),
            b"_CHECKCODE",
            g_public_key.as_bytes().as_slice(),
            s_public_key.as_bytes().as_slice(),
        ]
        .concat()
    }

    fn check_code(
        &self,
        app_info: &str,
        our_public_key: Curve25519PublicKey,
        their_public_key: Curve25519PublicKey,
    ) -> CheckCode {
        let mut bytes = [0u8; 2];
        let info = self.check_code_info(app_info, our_public_key, their_public_key);

        let ret = match self {
            Role::Sender { sender_context, .. } => sender_context.export(&info, &mut bytes),
            Role::Recipient { sender_context, .. } => sender_context.export(&info, &mut bytes),
        };

        #[allow(clippy::expect_used)]
        ret.expect("We should be able to generate a check code, as it's just two bytes");

        CheckCode { bytes }
    }
}

struct UnidirectionalHkpeChannel<T> {
    /// The established HPKE context.
    sender_context: T,

    /// The application prefix which will be used as the info string to derive
    /// secrets.
    application_info_prefix: String,

    /// Our own Curve25519 public key which was used to establish the HPKE
    /// channel.
    our_public_key: Curve25519PublicKey,

    /// The other side's Curve25519 public key which was used to establish the
    /// HPKE channel.
    their_public_key: Curve25519PublicKey,
}

/// The result of the creation of a bidirectional and fully established HPKE
/// channel.
pub struct BidirectionalCreationResult<T> {
    /// The established HPKE channel.
    pub channel: EstablishedHpkeChannel,
    /// The plaintext of the initial message.
    pub message: T,
}

/// A fully established HPKE channel.
///
/// This channel allows full bidirecional communication with the other side.
pub struct EstablishedHpkeChannel {
    /// Our own Curve25519 public key which was used to establish the HPKE
    /// channel.
    our_public_key: Curve25519PublicKey,

    /// The other side's Curve25519 public key which was used to establish the
    /// HPKE channel.
    their_public_key: Curve25519PublicKey,

    /// Our device's role in the HPKE channel, i.e. are we the initiator
    /// (device S) or the recipient (device G)?
    role: Role,

    /// The check code, generated on both devices and shared out-of-band, which
    /// needs to match to ensure both sides are using the same secret.
    check_code: CheckCode,
}

impl core::fmt::Debug for EstablishedHpkeChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EstablishedHpkeChannel")
            .field("our_public_key", &self.our_public_key)
            .field("their_public_key", &self.their_public_key)
            .field("check_code", &self.check_code)
            .field("role", &self.role)
            .finish()
    }
}

impl EstablishedHpkeChannel {
    /// Get our [`Curve25519PublicKey`].
    ///
    /// This public key needs to be sent to the other side so that it can
    /// complete the HPKE channel establishment.
    pub const fn public_key(&self) -> Curve25519PublicKey {
        self.our_public_key
    }

    /// Get the [`Curve25519PublicKey`] of the other participant in this
    /// [`EstablishedHpkeChannel`].
    pub const fn their_public_key(&self) -> Curve25519PublicKey {
        self.their_public_key
    }

    /// Get the [`CheckCode`] which uniquely identifies this
    /// [`EstablishedHpkeChannel`] session.
    ///
    /// This check code can be used to check that both sides of the session are
    /// indeed using the same shared secret.
    pub fn check_code(&self) -> &CheckCode {
        &self.check_code
    }

    /// Seal the given plaintext using the associated data and this
    /// [`EstablishedHpkeChannel`].
    ///
    /// This method will encrypt the given plaintext for the other side of this
    /// [`EstablishedHpkeChannel`].
    ///
    /// # Panics
    ///
    /// If the message limit is reached. It's possible to seal 2^64 messages
    /// with this channel. The other reason why this might panic if the
    /// additional associated data is too big, it has to be shorter than
    /// 2^64 bytes.
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Message {
        let ret = match &mut self.role {
            Role::Sender { sender_context, .. } => sender_context.seal(plaintext, aad),
            Role::Recipient { response_context, .. } => response_context.seal(plaintext, aad),
        };

        #[allow(clippy::expect_used)]
        let ciphertext = ret.expect(
            "We should be able to seal a plaintext, unless we're overflowed the sequence counter",
        );

        Message { ciphertext }
    }

    /// Open the given message with the given additional associated data using
    /// this [`EstablishedHpkeChannel`].
    ///
    /// This method will decrypt the given message which was encrypted using a
    /// matching [`EstablishedHpkeChannel`].
    pub fn open(&mut self, message: &Message, aad: &[u8]) -> Result<Vec<u8>, Error> {
        let ret = match &mut self.role {
            Role::Sender { response_context, .. } => {
                response_context.open(&message.ciphertext, aad)
            }
            Role::Recipient { sender_context, .. } => sender_context.open(&message.ciphertext, aad),
        };

        ret.map_err(|_| Error::Decryption)
    }
}
