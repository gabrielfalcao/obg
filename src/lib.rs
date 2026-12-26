#![allow(deprecated)]

pub mod aescbc;
#[doc(inline)]
pub use aescbc::{
    Aes256CbcCodec,
    Aes256CbcConfig,
    Aes256Key,
    AesCbcPaddingConfig,
    AesCbcPaddingMethod,
    Ansix923,
    B128,
    B256,
    BLOCK_SIZE,
    DerivationScheme,
    EncryptionEngine,
    IV_CYCLES,
    IV_SIZE,
    KEY_CYCLES,
    KEY_SIZE,
    Padder128,
    Padding,
    Pbkdf2BlockLength,
    Pbkdf2Config,
    Pbkdf2Hasher,
    Pbkdf2HashingAlgo,
    SALT_CYCLES,
    pbkdf2_sha256,
    pbkdf2_sha256_128bits,
    pbkdf2_sha256_256bits,
    pbkdf2_sha384,
    pbkdf2_sha384_128bits,
    pbkdf2_sha384_256bits,
    pbkdf2_sha512,
    pbkdf2_sha512_128bits,
    pbkdf2_sha512_256bits,
    xor,
    xor_128,
    xor_256,
};

pub mod clap;

pub mod config;
#[doc(inline)] pub use config::{Config, GeoConfig, IVConfig, PasswordConfig};

pub mod errors;
#[doc(inline)] pub use errors::{DecryptionError, EncryptionError, Error, YamlFileError};

pub mod hashis;
#[doc(inline)]
pub use hashis::{CrcAlgo, GO_64, JC_32, MS_64, WE_64, XF_32, gcrc128, gcrc256};

pub mod ioutils;
#[doc(inline)]
pub use ioutils::{
    ReadFile,
    absolute_path,
    file_exists,
    homedir,
    open_write,
    read_bytes,
    read_bytes_high_water_mark,
    read_file,
    resolved_path,
};

pub mod serial;
#[doc(inline)] pub use serial::YamlFile;
