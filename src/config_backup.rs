//! Password-protected backup and restore of the config files.
//!
//! The backup is a tar archive in the format written by
//! `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256`, so it can be
//! opened without RustDesk:
//!
//! ```sh
//! openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -in <file> | tar x
//! ```

use hbb_common::{
    anyhow::anyhow,
    bail,
    config::{Config, APP_NAME},
    ResultType,
};
use std::{fs, num::NonZeroU32, path::Path};

const PBKDF2_ITERATIONS: NonZeroU32 = match NonZeroU32::new(600_000) {
    Some(n) => n,
    None => panic!("PBKDF2 iterations must be non-zero"),
};
const MAGIC: &[u8] = b"Salted__";
const SALT_LEN: usize = 8;
const KEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const TAR_BLOCK: usize = 512;
const TAR_NAME_LEN: usize = 100;
const PEERS_DIR: &str = "peers";

pub fn export(password: &str, output: &str) -> ResultType<()> {
    if password.is_empty() {
        bail!("Empty password");
    }
    let mut archive = Vec::new();
    for (name, data) in config_files(&Config::path(""))? {
        tar_entry(&name, &data, &mut archive)?;
    }
    // A tar archive ends with two zero blocks.
    archive.resize(archive.len() + 2 * TAR_BLOCK, 0);

    let mut salt = [0u8; SALT_LEN];
    hbb_common::rand::RngCore::fill_bytes(&mut hbb_common::rand::thread_rng(), &mut salt);
    fs::write(output, encrypt(password.as_bytes(), &salt, &archive))?;
    Ok(())
}

/// Replaces the config files with the ones in a backup made by [`export`].
///
/// The running process still holds the old config in memory and would write it
/// back, so the caller has to restart the app right after this returns.
pub fn import(password: &str, input: &str) -> ResultType<()> {
    let archive = decrypt(password.as_bytes(), &fs::read(input)?)?;
    let files = untar(&archive, &APP_NAME.read().unwrap())?;
    let dir = Config::path("");
    fs::create_dir_all(dir.join(PEERS_DIR))?;
    for (name, data) in files {
        fs::write(dir.join(name), data)?;
    }
    Ok(())
}

// The config files are the ones named after the app in the config directory,
// plus one file per peer. On mobile the directory also holds unrelated files.
fn is_config_file(name: &str, app_name: &str) -> bool {
    let (is_peer, file) = match name.split_once('/') {
        Some((PEERS_DIR, file)) => (true, file),
        Some(_) => return false,
        None => (false, name),
    };
    !file.is_empty()
        && file != "."
        && file != ".."
        && !file.contains(['/', '\\'])
        && (is_peer || file.starts_with(app_name))
}

fn config_files(dir: &Path) -> ResultType<Vec<(String, Vec<u8>)>> {
    let app_name = APP_NAME.read().unwrap().clone();
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if is_config_file(&name, &app_name) && entry.file_type()?.is_file() {
            files.push((name, fs::read(entry.path())?));
        }
    }
    let peers = dir.join(PEERS_DIR);
    if peers.is_dir() {
        for entry in fs::read_dir(peers)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                let name = format!("{}/{}", PEERS_DIR, entry.file_name().to_string_lossy());
                files.push((name, fs::read(entry.path())?));
            }
        }
    }
    if files.is_empty() {
        bail!("No config files found");
    }
    files.sort();
    Ok(files)
}

fn tar_entry(name: &str, data: &[u8], out: &mut Vec<u8>) -> ResultType<()> {
    if name.len() > TAR_NAME_LEN {
        bail!("File name too long: {}", name);
    }
    let mtime = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let mut header = [0u8; TAR_BLOCK];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000600\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    header[136..148].copy_from_slice(format!("{:011o}\0", mtime).as_bytes());
    // The checksum is computed with its own field filled with spaces.
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..265].copy_from_slice(b"ustar\x0000");
    let checksum: u32 = header.iter().map(|b| *b as u32).sum();
    header[148..156].copy_from_slice(format!("{:06o}\0 ", checksum).as_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out.resize(out.len() + (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK, 0);
    Ok(())
}

fn tar_octal(field: &[u8]) -> ResultType<usize> {
    let digits = std::str::from_utf8(field)?.trim_matches(['\0', ' ']);
    Ok(usize::from_str_radix(digits, 8)?)
}

// Only accepts what `export` writes. The encryption does not authenticate the
// file, so the header checksums and the file name rules are what reject a
// wrong password that happens to decrypt, or an archive that was tampered with.
fn untar(archive: &[u8], app_name: &str) -> ResultType<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    let mut pos = 0;
    while let Some(header) = archive.get(pos..pos + TAR_BLOCK) {
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let checksum: usize = header
            .iter()
            .enumerate()
            .map(|(i, b)| if (148..156).contains(&i) { b' ' } else { *b } as usize)
            .sum();
        if tar_octal(&header[148..156]).ok() != Some(checksum) {
            bail!("Wrong password or corrupted file");
        }
        let name = &header[..TAR_NAME_LEN];
        let name = &name[..name.iter().position(|b| *b == 0).unwrap_or(TAR_NAME_LEN)];
        let name = String::from_utf8_lossy(name).to_string();
        if header[156] != b'0' || !is_config_file(&name, app_name) {
            bail!("Unexpected file in the backup: {}", name);
        }
        let start = pos + TAR_BLOCK;
        let size = tar_octal(&header[124..136])?;
        let Some(data) = start.checked_add(size).and_then(|end| archive.get(start..end)) else {
            bail!("Wrong password or corrupted file");
        };
        files.push((name, data.to_vec()));
        pos = start + size + (TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK;
    }
    if files.is_empty() {
        bail!("No config files found");
    }
    Ok(files)
}

fn derive_key_iv(password: &[u8], salt: &[u8]) -> [u8; KEY_LEN + IV_LEN] {
    let mut key_iv = [0u8; KEY_LEN + IV_LEN];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        PBKDF2_ITERATIONS,
        salt,
        password,
        &mut key_iv,
    );
    key_iv
}

fn encrypt(password: &[u8], salt: &[u8; SALT_LEN], data: &[u8]) -> Vec<u8> {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};

    let key_iv = derive_key_iv(password, salt);
    let (key, iv) = key_iv.split_at(KEY_LEN);
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(salt);
    out.extend(
        cbc::Encryptor::<aes::Aes256>::new(key.into(), iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(data),
    );
    out
}

fn decrypt(password: &[u8], data: &[u8]) -> ResultType<Vec<u8>> {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};

    let Some(data) = data.strip_prefix(MAGIC).filter(|d| d.len() > SALT_LEN) else {
        bail!("Not a config backup");
    };
    let (salt, ciphertext) = data.split_at(SALT_LEN);
    let key_iv = derive_key_iv(password, salt);
    let (key, iv) = key_iv.split_at(KEY_LEN);
    cbc::Decryptor::<aes::Aes256>::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| anyhow!("Wrong password or corrupted file"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Produced by:
    //   printf 'rustdesk' | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 \
    //     -md sha256 -S 0102030405060708 -pass pass:secret | xxd -p
    // OpenSSL 3 leaves out the "Salted__" header when the salt is given with -S.
    const OPENSSL_CIPHERTEXT: &str = "355d97849eddfda91fa9557177495e83";

    #[test]
    fn encrypt_matches_openssl() {
        let out = encrypt(b"secret", &[1, 2, 3, 4, 5, 6, 7, 8], b"rustdesk");
        assert_eq!(&out[..8], b"Salted__");
        assert_eq!(&out[8..16], &[1, 2, 3, 4, 5, 6, 7, 8]);
        let hex: String = out[16..].iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, OPENSSL_CIPHERTEXT);

        assert_eq!(decrypt(b"secret", &out).unwrap(), b"rustdesk");
        assert!(decrypt(b"wrong", &out).is_err());
        assert!(decrypt(b"secret", b"rustdesk").is_err());
    }

    #[test]
    fn tar_round_trip() {
        let files = vec![
            ("RustDesk.toml".to_owned(), b"id = '1'".to_vec()),
            ("peers/1.toml".to_owned(), vec![7u8; 600]),
        ];
        let mut archive = Vec::new();
        for (name, data) in &files {
            tar_entry(name, data, &mut archive).unwrap();
        }
        archive.resize(archive.len() + 2 * TAR_BLOCK, 0);
        // header + data rounded up to a block, per file, plus the end marker
        assert_eq!(archive.len(), (2 + 3 + 2) * TAR_BLOCK);
        assert_eq!(&archive[257..265], b"ustar\x0000");
        assert_eq!(untar(&archive, "RustDesk").unwrap(), files);

        archive[0] ^= 1;
        assert!(untar(&archive, "RustDesk").is_err());
    }

    #[test]
    fn untar_rejects_files_outside_the_config() {
        for name in [
            "../RustDesk.toml",
            "peers/../RustDesk.toml",
            "peers/a/b.toml",
            "/tmp/RustDesk.toml",
            "other.toml",
            "flutter_assets/a",
        ] {
            let mut archive = Vec::new();
            tar_entry(name, b"x", &mut archive).unwrap();
            assert!(untar(&archive, "RustDesk").is_err(), "{}", name);
        }
    }
}
