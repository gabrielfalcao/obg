/*!
# Guiding Thought
> The inventor of a cryptosystem must not only find a means for
> rendering information unintelligible, he must use a process which
> is logical and reproducible at the receiving end. All of you know
> already that we use things called "keys" which absolutely
> determine the specific encryption process. It follows from what I
> have just said that we always produce at least two of them, one
> for. the sender. one for the recipient. Through its application,
> and only through its application, the recipient is able to
> reverse, unscramble, or otherwise undo the encryption process.
 **David G. Boak -- National Security Agency -- 1973**
!*/

#[doc(hidden)] pub mod cdc;
#[doc(inline)]
pub use cdc::{Aes256CbcCodec, Aes256Key, EncryptionEngine};

#[doc(hidden)] pub mod config;
#[doc(inline)]
pub use config::{
    Aes256CbcConfig,
    AesCbcPaddingConfig,
    AesCbcPaddingMethod,
    Pbkdf2BlockLength,
    Pbkdf2Config,
    Pbkdf2Hasher,
    Pbkdf2HashingAlgo,
};

#[doc(hidden)] pub mod gb;
#[doc(inline)]
pub use gb::{BLOCK_SIZE, IV_CYCLES, IV_SIZE, KEY_CYCLES, KEY_SIZE, SALT_CYCLES};

#[doc(hidden)] pub mod kd;
#[doc(inline)]
pub use kd::{
    DerivationScheme,
    pbkdf2_sha256,
    pbkdf2_sha256_128bits,
    pbkdf2_sha256_256bits,
    pbkdf2_sha384,
    pbkdf2_sha384_128bits,
    pbkdf2_sha384_256bits,
    pbkdf2_sha512,
    pbkdf2_sha512_128bits,
    pbkdf2_sha512_256bits,
};

#[doc(hidden)] pub mod pad;
#[doc(inline)] pub use pad::{Ansix923, Padder128, Padding};

#[doc(hidden)] pub mod tp;
#[doc(inline)] pub use tp::{B128, B256};

#[doc(hidden)] pub mod xor;
#[doc(inline)] pub use xor::{xor, xor_128, xor_256};
