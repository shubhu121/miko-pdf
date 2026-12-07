//! The primitives the standard security handler is built from: MD5, SHA-2,
//! AES and the operating system's random bytes, and SASLprep for revision 6
//! passwords. With the `encryption` feature off each one answers
//! [`DecryptionError::UnsupportedEncryption`], and the crates behind them are
//! not built.

use super::DecryptionError;

pub(super) use imp::*;

#[cfg(feature = "encryption")]
mod imp {
    use super::super::pkcs5::Pkcs5;
    use super::DecryptionError;
    use aes::cipher::{BlockModeDecrypt as _, BlockModeEncrypt as _, KeyInit as _, KeyIvInit as _};
    use md5::{Digest as _, Md5};
    use sha2::{Sha256, Sha384, Sha512};

    type AesBlock = aes::cipher::Block<aes::Aes128>;

    /// `key` as the `N`-byte key a cipher takes.
    fn fixed<const N: usize>(key: &[u8]) -> Result<&[u8; N], DecryptionError> {
        key.try_into().map_err(|_| DecryptionError::InvalidKeyLength)
    }

    fn block_mut(block: &mut [u8]) -> &mut AesBlock {
        block.try_into().expect("AES block must be 16 bytes")
    }

    /// The MD5 digest of `parts`, fed in order.
    pub(crate) fn md5(parts: &[&[u8]]) -> Result<[u8; 16], DecryptionError> {
        let mut hasher = Md5::new();
        for part in parts {
            hasher.update(part);
        }
        Ok(hasher.finalize().into())
    }

    /// The SHA-256 digest of `parts`, fed in order.
    pub(crate) fn sha256(parts: &[&[u8]]) -> Result<Vec<u8>, DecryptionError> {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        Ok(hasher.finalize().to_vec())
    }

    pub(crate) fn sha384(data: &[u8]) -> Result<Vec<u8>, DecryptionError> {
        Ok(Sha384::digest(data).to_vec())
    }

    pub(crate) fn sha512(data: &[u8]) -> Result<Vec<u8>, DecryptionError> {
        Ok(Sha512::digest(data).to_vec())
    }

    /// AES-128 CBC over whole 16-byte blocks of `data` in place, no padding.
    pub(crate) fn aes128_cbc_encrypt(data: &mut [u8], key: &[u8; 16], iv: &[u8; 16]) -> Result<(), DecryptionError> {
        let mut cipher = cbc::Encryptor::<aes::Aes128>::new(fixed::<16>(key)?.into(), iv.into());
        for block in data.as_chunks_mut::<16>().0 {
            cipher.encrypt_block(block_mut(block));
        }
        Ok(())
    }

    /// AES-256 CBC with a zero IV over whole 16-byte blocks of `data` in place,
    /// no padding.
    pub(crate) fn aes256_cbc(data: &mut [u8], key: [u8; 32], encrypt: bool) -> Result<(), DecryptionError> {
        let iv = [0u8; 16];
        if encrypt {
            let mut cipher = cbc::Encryptor::<aes::Aes256>::new(&key.into(), &iv.into());
            for block in data.as_chunks_mut::<16>().0 {
                cipher.encrypt_block(block_mut(block));
            }
        } else {
            let mut cipher = cbc::Decryptor::<aes::Aes256>::new(&key.into(), &iv.into());
            for block in data.as_chunks_mut::<16>().0 {
                cipher.decrypt_block(block_mut(block));
            }
        }
        Ok(())
    }

    /// AES-256 ECB over one 16-byte block in place.
    pub(crate) fn aes256_ecb(data: &mut [u8; 16], key: [u8; 32], encrypt: bool) -> Result<(), DecryptionError> {
        if encrypt {
            ecb::Encryptor::<aes::Aes256>::new(&key.into()).encrypt_block(block_mut(data));
        } else {
            ecb::Decryptor::<aes::Aes256>::new(&key.into()).decrypt_block(block_mut(data));
        }
        Ok(())
    }

    /// AES-CBC with PKCS#5 padding under a 16- or 32-byte `key`: `plaintext`
    /// encrypted into `buffer`, which holds it and room for the padding.
    pub(crate) fn aes_cbc_encrypt_padded(
        key: &[u8], iv: &[u8; 16], buffer: &mut [u8], plaintext_len: usize,
    ) -> Result<(), DecryptionError> {
        let padded = match key.len() {
            16 => cbc::Encryptor::<aes::Aes128>::new(fixed::<16>(key)?.into(), iv.into())
                .encrypt_padded::<Pkcs5>(buffer, plaintext_len)
                .map(|_| ()),
            32 => cbc::Encryptor::<aes::Aes256>::new(fixed::<32>(key)?.into(), iv.into())
                .encrypt_padded::<Pkcs5>(buffer, plaintext_len)
                .map(|_| ()),
            _ => return Err(DecryptionError::InvalidKeyLength),
        };
        padded.map_err(|_| DecryptionError::Padding)
    }

    /// The plaintext of `data`, AES-CBC with PKCS#5 padding under a 16- or
    /// 32-byte `key`.
    pub(crate) fn aes_cbc_decrypt_padded(
        key: &[u8], iv: &[u8; 16], data: &mut [u8],
    ) -> Result<Vec<u8>, DecryptionError> {
        let plain = match key.len() {
            16 => cbc::Decryptor::<aes::Aes128>::new(fixed::<16>(key)?.into(), iv.into())
                .decrypt_padded::<Pkcs5>(data)
                .map(<[u8]>::to_vec),
            32 => cbc::Decryptor::<aes::Aes256>::new(fixed::<32>(key)?.into(), iv.into())
                .decrypt_padded::<Pkcs5>(data)
                .map(<[u8]>::to_vec),
            _ => return Err(DecryptionError::InvalidKeyLength),
        };
        plain.map_err(|_| DecryptionError::Padding)
    }

    /// Fill `bytes` from the operating system's random number generator.
    pub(crate) fn random(bytes: &mut [u8]) -> Result<(), DecryptionError> {
        getrandom::fill(bytes).expect("OS random number generator failed");
        Ok(())
    }

    /// `password` normalized by SASLprep (RFC 4013).
    pub(crate) fn saslprep(password: &str) -> Result<String, DecryptionError> {
        Ok(stringprep::saslprep(password)?.into_owned())
    }
}

#[cfg(not(feature = "encryption"))]
mod imp {
    use super::DecryptionError;

    const OFF: DecryptionError = DecryptionError::UnsupportedEncryption;

    pub(crate) fn md5(_: &[&[u8]]) -> Result<[u8; 16], DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn sha256(_: &[&[u8]]) -> Result<Vec<u8>, DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn sha384(_: &[u8]) -> Result<Vec<u8>, DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn sha512(_: &[u8]) -> Result<Vec<u8>, DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn aes128_cbc_encrypt(_: &mut [u8], _: &[u8; 16], _: &[u8; 16]) -> Result<(), DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn aes256_cbc(_: &mut [u8], _: [u8; 32], _: bool) -> Result<(), DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn aes256_ecb(_: &mut [u8; 16], _: [u8; 32], _: bool) -> Result<(), DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn aes_cbc_encrypt_padded(
        _: &[u8], _: &[u8; 16], _: &mut [u8], _: usize,
    ) -> Result<(), DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn aes_cbc_decrypt_padded(_: &[u8], _: &[u8; 16], _: &mut [u8]) -> Result<Vec<u8>, DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn random(_: &mut [u8]) -> Result<(), DecryptionError> {
        Err(OFF)
    }

    pub(crate) fn saslprep(_: &str) -> Result<String, DecryptionError> {
        Err(OFF)
    }
}
