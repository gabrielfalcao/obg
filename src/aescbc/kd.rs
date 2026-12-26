use std::fmt;

use clap::{ValueEnum, builder::PossibleValue};
use pbkdf2::{
    pbkdf2_hmac,
    sha2::{Sha256, Sha384, Sha512},
};
use serde::{self, Deserialize, Serialize};

use crate::{
    aescbc::{
        config::Pbkdf2HashingAlgo,
        tp::{B128, B256},
    },
    errors::Error,
    hashis::{CrcAlgo, gcrc128, gcrc256},
    serial::YamlFile,
};

pub fn pbkdf2_sha256(data: &[u8], st: &[u8], it: u32, length: usize) -> Vec<u8> {
    let mut key: Vec<u8> = Vec::with_capacity(length);
    key.resize(length, 0x00);
    let mut key = key.as_mut_slice();
    pbkdf2_hmac::<Sha256>(data, st, it, &mut key);
    key.to_vec()
}

pub fn pbkdf2_sha256_128bits(data: &[u8], st: &[u8], it: u32) -> B128 {
    let mut result: B128 = [0x0; 16];
    let key = pbkdf2_sha256(data, st, it, 256);
    for chunk in key.chunks(16) {
        for (pos, v) in chunk.iter().enumerate() {
            result[pos] = result[pos] ^ v;
        }
    }
    result
}

pub fn pbkdf2_sha256_256bits(data: &[u8], st: &[u8], it: u32) -> B256 {
    let mut result: B256 = [0x0; 32];
    let key = pbkdf2_sha256(data, st, it, 256);
    for chunk in key.chunks(32) {
        for (pos, v) in chunk.iter().enumerate() {
            result[pos] = result[pos] ^ v;
        }
    }
    result
}

pub fn pbkdf2_sha384(data: &[u8], st: &[u8], it: u32, length: usize) -> Vec<u8> {
    let mut key: Vec<u8> = Vec::with_capacity(length);
    key.resize(length, 0x00);
    let mut key = key.as_mut_slice();
    pbkdf2_hmac::<Sha384>(data, st, it, &mut key);
    key.to_vec()
}

pub fn pbkdf2_sha384_128bits(data: &[u8], st: &[u8], it: u32) -> B128 {
    let mut result: B128 = [0x0; 16];
    let key = pbkdf2_sha384(data, st, it, 256);
    for chunk in key.chunks(16) {
        for (pos, v) in chunk.iter().enumerate() {
            result[pos] = result[pos] ^ v;
        }
    }
    result
}

pub fn pbkdf2_sha384_256bits(data: &[u8], st: &[u8], it: u32) -> B256 {
    let mut result: B256 = [0x0; 32];
    let key = pbkdf2_sha384(data, st, it, 256);
    for chunk in key.chunks(32) {
        for (pos, v) in chunk.iter().enumerate() {
            result[pos] = result[pos] ^ v;
        }
    }
    result
}

pub fn pbkdf2_sha512(data: &[u8], st: &[u8], it: u32, length: usize) -> Vec<u8> {
    let mut key: Vec<u8> = Vec::with_capacity(length);
    key.resize(length, 0x00);
    let mut key = key.as_mut_slice();
    pbkdf2_hmac::<Sha512>(data, st, it, &mut key);
    key.to_vec()
}

pub fn pbkdf2_sha512_128bits(data: &[u8], st: &[u8], it: u32) -> B128 {
    let mut result: B128 = [0x0; 16];
    let key = pbkdf2_sha512(data, st, it, 256);
    for chunk in key.chunks(16) {
        for (pos, v) in chunk.iter().enumerate() {
            result[pos] = result[pos] ^ v;
        }
    }
    result
}

pub fn pbkdf2_sha512_256bits(data: &[u8], st: &[u8], it: u32) -> B256 {
    let mut result: B256 = [0x0; 32];
    let key = pbkdf2_sha512(data, st, it, 256);
    for chunk in key.chunks(32) {
        for (pos, v) in chunk.iter().enumerate() {
            result[pos] = result[pos] ^ v;
        }
    }
    result
}

#[derive(PartialEq, Clone, Serialize, Deserialize, Debug)]
#[serde(untagged)]
pub enum DerivationScheme {
    #[serde(rename = "pbkdf2")]
    Pbkdf2(Pbkdf2HashingAlgo),
    #[serde(rename = "crc")]
    Crc(CrcAlgo),
}
impl DerivationScheme {
    pub fn derive(&self, data: &[u8], st: &[u8], it: u32) -> Vec<u8> {
        match self {
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_256) => {
                pbkdf2_sha256(data, st, it, 32)
            }
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_384) => {
                pbkdf2_sha384(data, st, it, 32)
            }
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_512) => {
                pbkdf2_sha512(data, st, it, 32)
            }
            DerivationScheme::Crc(CrcAlgo::GcRc128) => gcrc128(data).to_vec(),
            DerivationScheme::Crc(CrcAlgo::GcRc256) => gcrc256(data).to_vec(),
        }
    }
}
impl ValueEnum for DerivationScheme {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_256),
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_384),
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_512),
            DerivationScheme::Crc(CrcAlgo::GcRc128),
            DerivationScheme::Crc(CrcAlgo::GcRc256),
        ]
    }
    fn to_possible_value(&self) -> Option<PossibleValue> {
        match &self {
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_256) => {
                Some(PossibleValue::new("ds_pbkdf2_sha3_256"))
            }
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_384) => {
                Some(PossibleValue::new("ds_pbkdf2_sha3_384"))
            }
            DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_512) => {
                Some(PossibleValue::new("ds_pbkdf2_sha3_512"))
            }
            DerivationScheme::Crc(CrcAlgo::GcRc128) => Some(PossibleValue::new("ds_crc_gcrc128")),
            DerivationScheme::Crc(CrcAlgo::GcRc256) => Some(PossibleValue::new("ds_crc_gcrc256")),
        }
    }
    fn from_str(input: &str, ignore_case: bool) -> Result<DerivationScheme, String> {
        let input = if ignore_case { input.to_lowercase() } else { input.to_string() };
        let input = input.trim();

        match input {
            "pbkdf2_sha3_256" => Ok(DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_256)),
            "pbkdf2_sha3_384" => Ok(DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_384)),
            "pbkdf2_sha3_512" => Ok(DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_512)),
            "crc_gcrc128" => Ok(DerivationScheme::Crc(CrcAlgo::GcRc128)),
            "crc_gcrc256" => Ok(DerivationScheme::Crc(CrcAlgo::GcRc256)),
            otherwise => Err(otherwise.to_string()),
        }
    }
}
#[cfg(test)]
mod derivation_scheme_serialization_tests {
    use k9::assert_equal;

    use crate::{
        aescbc::{config::Pbkdf2HashingAlgo, kd::DerivationScheme},
        errors::Error,
        hashis::CrcAlgo,
    };

    #[test]
    pub fn test_pbkdf2_sha3_256() -> Result<(), Error> {
        let ds = DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_256);
        assert_equal!(serde_yaml::to_string(&ds)?, format!("pbkdf2_sha3_256\n"));
        Ok(())
    }
    #[test]
    pub fn test_pbkdf2_sha3_384() -> Result<(), Error> {
        let ds = DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_384);
        assert_equal!(serde_yaml::to_string(&ds)?, format!("pbkdf2_sha3_384\n"));
        Ok(())
    }
    #[test]
    pub fn test_pbkdf2_sha3_512() -> Result<(), Error> {
        let ds = DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_512);
        assert_equal!(serde_yaml::to_string(&ds)?, format!("pbkdf2_sha3_512\n"));
        Ok(())
    }
    #[test]
    pub fn test_crc_gcrc128() -> Result<(), Error> {
        let ds = DerivationScheme::Crc(CrcAlgo::GcRc128);
        assert_equal!(serde_yaml::to_string(&ds)?, format!("crc_gcrc128\n"));
        Ok(())
    }
    #[test]
    pub fn test_crc_gcrc256() -> Result<(), Error> {
        let ds = DerivationScheme::Crc(CrcAlgo::GcRc256);
        assert_equal!(serde_yaml::to_string(&ds)?, format!("crc_gcrc256\n"));
        Ok(())
    }
}
// impl FromStr for DerivationScheme {
//     fn from_str(s: &str) -> Result<Self, std::err::Error> {

//     }
// }
impl YamlFile for DerivationScheme {
    fn default() -> Result<DerivationScheme, Error> {
        Ok(DerivationScheme::Pbkdf2(Pbkdf2HashingAlgo::Sha3_512))
    }
}

impl fmt::Display for DerivationScheme {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "ds_{}",
            match self {
                DerivationScheme::Crc(a) => format!("{}", a),
                DerivationScheme::Pbkdf2(a) => format!("{}", a),
            }
        )
    }
}

#[cfg(test)]
mod pbkdf2_sha256_tests {
    use k9::assert_equal;

    use crate::aescbc::kd::{pbkdf2_sha256, pbkdf2_sha256_128bits, pbkdf2_sha256_256bits};

    #[test]
    pub fn test_pbkdf2_sha256() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        let iterations = 0x53;

        let dhmac = pbkdf2_sha256(password, salt, iterations, 16);

        assert_equal!(dhmac.len(), 16);
        assert_equal!(
            dhmac,
            [222, 238, 112, 133, 157, 251, 221, 234, 38, 255, 223, 38, 179, 123, 117, 91,]
        );
    }
    #[test]
    pub fn test_pbkdf2_sha256_128bits() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        let iterations = 0x53;

        let dhmac = pbkdf2_sha256_128bits(password, salt, iterations);

        assert_equal!(dhmac.len(), 16);
        assert_equal!(
            dhmac.to_vec(),
            [226, 167, 137, 135, 53, 236, 170, 53, 68, 238, 132, 46, 73, 194, 100, 143,].to_vec()
        );
    }
    #[test]
    pub fn test_pbkdf2_sha256_256bits() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        // XXX: https://www.one-tab.com/page/zT-wGbjAS_aXz6eV9_u9Ig
        let iterations = 0x53;

        let dhmac = pbkdf2_sha256_256bits(password, salt, iterations);

        assert_equal!(dhmac.len(), 32);
        assert_equal!(
            dhmac.to_vec(),
            [
                6, 209, 29, 174, 235, 49, 104, 112, 78, 57, 217, 246, 110, 115, 93, 28, 228, 118,
                148, 41, 222, 221, 194, 69, 10, 215, 93, 216, 39, 177, 57, 147,
            ]
            .to_vec()
        );
    }
}

#[cfg(test)]
mod pbkdf2_sha384_tests {
    use k9::assert_equal;

    use crate::aescbc::kd::{pbkdf2_sha384, pbkdf2_sha384_128bits, pbkdf2_sha384_256bits};

    #[test]
    pub fn test_pbkdf2_sha384() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        let iterations = 0x53;

        let dhmac = pbkdf2_sha384(password, salt, iterations, 24);

        assert_equal!(dhmac.len(), 24);
        assert_equal!(
            dhmac,
            [
                191, 187, 24, 193, 101, 100, 143, 136, 192, 199, 152, 218, 12, 44, 152, 235, 104,
                185, 78, 143, 35, 174, 102, 150,
            ]
            .to_vec()
        );
    }
    #[test]
    pub fn test_pbkdf2_sha384_128bits() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        let iterations = 0x53;

        let dhmac = pbkdf2_sha384_128bits(password, salt, iterations);

        assert_equal!(dhmac.len(), 16);
        assert_equal!(
            dhmac.to_vec(),
            [231, 183, 16, 120, 213, 23, 119, 66, 246, 104, 151, 191, 132, 222, 5, 251,].to_vec()
        );
    }
    #[test]
    pub fn test_pbkdf2_sha384_256bits() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        let iterations = 0x53;

        let dhmac = pbkdf2_sha384_256bits(password, salt, iterations);

        assert_equal!(dhmac.len(), 32);
        assert_equal!(
            dhmac.to_vec(),
            [
                67, 187, 253, 10, 142, 53, 113, 88, 93, 161, 79, 30, 212, 142, 109, 34, 164, 12,
                237, 114, 91, 34, 6, 26, 171, 201, 216, 161, 80, 80, 104, 217,
            ]
            .to_vec()
        );
    }
}

#[cfg(test)]
mod pbkdf2_sha512_tests {
    use k9::assert_equal;

    use crate::aescbc::kd::{pbkdf2_sha512, pbkdf2_sha512_128bits, pbkdf2_sha512_256bits};

    #[test]
    pub fn test_pbkdf2_sha512() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        let iterations = 0x53;

        let dhmac = pbkdf2_sha512(password, salt, iterations, 24);

        assert_equal!(dhmac.len(), 24);
        assert_equal!(
            dhmac,
            [
                27, 123, 151, 156, 110, 67, 203, 120, 221, 103, 15, 209, 146, 132, 163, 183, 234,
                181, 175, 200, 155, 9, 125, 51,
            ]
            .to_vec()
        );
    }
    #[test]
    pub fn test_pbkdf2_sha512_128bits() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        let iterations = 0x53;

        let dhmac = pbkdf2_sha512_128bits(password, salt, iterations);

        assert_equal!(dhmac.len(), 16);
        assert_equal!(
            dhmac.to_vec(),
            [30, 171, 200, 248, 233, 72, 222, 120, 131, 233, 9, 190, 79, 168, 180, 43,]
        );
    }
    #[test]
    pub fn test_pbkdf2_sha512_256bits() {
        let password =
            b"Cras quis luctus tellus. Curabitur consectetur eu neque nec auctor. Curabitur.";
        let salt = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. Mauris sed finibus.";
        let iterations = 0x53;

        let dhmac = pbkdf2_sha512_256bits(password, salt, iterations);

        assert_equal!(dhmac.len(), 32);
        assert_equal!(
            dhmac.to_vec(),
            [
                233, 156, 121, 95, 177, 190, 8, 4, 87, 177, 54, 50, 145, 37, 118, 132, 247, 55,
                177, 167, 88, 246, 214, 124, 212, 88, 63, 140, 222, 141, 194, 175,
            ]
            .to_vec()
        );
    }
}
