use core::any::Any;

use tc_dh_key::{DhPrivateKey, DhPublicKey};

use crate::Params;

/// The params of the IES row: this side's private key and the other side's public key, with what
/// Bouncy Castle's IesParameters holds. Bouncy Castle C#'s own BufferedIesCipher throws in Init, so
/// there the four go to IesEngine.Init instead.
pub struct IesDhParams {
    private_key: DhPrivateKey,
    public_key: DhPublicKey,
    derivation_v: Vec<u8>,
    encoding_v: Vec<u8>,
    mac_key_bits: usize,
}

impl IesDhParams {
    /// The params of the two keys and of Bouncy Castle's `IesParameters`: the derivation and
    /// encoding
    /// vectors of the KDF and the MAC, and the size of the MAC key in bits. Nothing is checked
    /// here. Constant time.
    pub fn new(
        private_key: DhPrivateKey,
        public_key: DhPublicKey,
        derivation_v: Vec<u8>,
        encoding_v: Vec<u8>,
        mac_key_bits: usize,
    ) -> Self {
        Self {
            private_key,
            public_key,
            derivation_v,
            encoding_v,
            mac_key_bits,
        }
    }

    /// This side's private key. Constant time.
    pub fn private_key(&self) -> &DhPrivateKey {
        &self.private_key
    }

    /// The other side's public key. Constant time.
    pub fn public_key(&self) -> &DhPublicKey {
        &self.public_key
    }

    /// The derivation vector, given to the KDF. Constant time.
    pub fn derivation_v(&self) -> &[u8] {
        &self.derivation_v
    }

    /// The encoding vector, given to the MAC. Constant time.
    pub fn encoding_v(&self) -> &[u8] {
        &self.encoding_v
    }

    /// The size of the MAC key in bits. Constant time.
    pub fn mac_key_bits(&self) -> usize {
        self.mac_key_bits
    }
}

impl Params for IesDhParams {
    fn as_any(&self) -> &dyn Any {
        self
    }
}
