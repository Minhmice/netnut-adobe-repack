use crate::Product;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{pbkdf2, signature};
use serde::Deserialize;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::{collections::HashSet, num::NonZeroU32};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek},
    path::Path,
};

pub fn verified(package: &Package, path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    crate::version::validate_local_path(path)?;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Kích thước hoặc SHA-256 không khớp.",
        )
    };
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    options.share_mode(1); // FILE_SHARE_READ: deny writes and rename while the handle is held.
    let mut file = options.open(path)?;
    if file.metadata()?.len() != package.size {
        return Err(invalid());
    }
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        context.update(&buffer[..count]);
    }
    let hex = b"0123456789ABCDEF";
    let actual = context.finish();
    if !actual
        .as_ref()
        .iter()
        .flat_map(|byte| [hex[(byte >> 4) as usize], hex[(byte & 15) as usize]])
        .eq(package.hash.bytes())
    {
        return Err(invalid());
    }
    file.rewind()?;
    Ok(file)
}

const MODULUS: &str = "4iToBCQ/AU3/RQ/vc5V9bRDPZ80Y3NARoGJeZdMuPx/pU0D+JCvDm62bLkl3e0oE+YAA5soiVo2T3PAGk/whpZ7ObrBNAsxgWiU4Im8VyHTrCen92oYNJOOQyXY7fXjCm+9H3xHnP/bOLdeQwEEXmkCCDRNPXb7fNDhUruMYkV1CL9dwC+jhVR47lrGqcbof0cRAL5WzHM/cNdANvTjaIIKskIgc23o0rRE4K56qISwhYIvMrIXZhsZf/dp9JSOGjF9X2ch8WLtkN8gVLYJQPR1xjr25OK66AMXAfpWAvLlnmEFp0248XhlOCCWeXMbpvyC6lvgDrwcj9s1fDKaatrqTaWMLqEoAWbuInGaexv5pU5zjhL5HEbLgXrZpyGxYAGBaelY6VbCPBomb/hyYVnLyzLeevmQ/Soc/cn3hcdZ4SvDWMMDLFGYmEvVMafKpJVdmD1vhSUtqLfVzGyu8RhWCOgM1Iq29Mm17M06K96BRbYPMMzcNnHdG6KVloRdB";

pub fn unlock(password: &str, record: &[u8; 48]) -> bool {
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        &record[..16],
        password.as_bytes(),
        &record[16..],
    )
    .is_ok()
}

pub fn create_lock(path: &Path, password: &str) -> io::Result<()> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::io::Write;
    let mut record = [0; 48];
    let (salt, hash) = record.split_at_mut(16);
    SystemRandom::new()
        .fill(salt)
        .map_err(|_| io::Error::other("Không tạo được salt"))?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        salt,
        password.as_bytes(),
        hash,
    );
    File::create_new(path)?.write_all(&record)
}

#[test]
fn local_lock_rejects_wrong_password_and_replacement() {
    let path = std::env::temp_dir().join(format!("netnut-test-{}", std::process::id()));
    create_lock(&path, "first pass").unwrap();
    assert!(create_lock(&path, "other pass").is_err());
    let record = std::fs::read(&path).unwrap().try_into().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(unlock("first pass", &record));
    assert!(!unlock("other pass", &record));
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Package {
    pub id: String,
    pub version: String,
    pub drive_id: String,
    pub size: u64,
    pub hash: String,
    pub resource_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Envelope {
    data: String,
    signature: String,
}

const CATALOG_LIMIT: usize = 32_768;

pub fn load_catalog(directory: &Path, products: &[Product]) -> io::Result<Vec<Package>> {
    let path = directory.join("RELAY.catalog");
    #[cfg(windows)]
    crate::version::validate_local_path(&path)?;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut input = Vec::new();
    file.take((CATALOG_LIMIT + 1) as u64)
        .read_to_end(&mut input)?;
    verify_catalog(&input, products)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn verify_catalog(input: &[u8], products: &[Product]) -> Result<Vec<Package>, &'static str> {
    if input.len() > CATALOG_LIMIT {
        return Err("Danh mục quá lớn.");
    }
    let envelope: Envelope = serde_json::from_slice(input).map_err(|_| "Danh mục không hợp lệ.")?;
    let data = STANDARD
        .decode(envelope.data)
        .map_err(|_| "Dữ liệu danh mục không hợp lệ.")?;
    let proof = STANDARD
        .decode(envelope.signature)
        .map_err(|_| "Chữ ký không hợp lệ.")?;
    let modulus = STANDARD.decode(MODULUS).expect("embedded public key");
    signature::RsaPublicKeyComponents {
        n: modulus.as_slice(),
        e: &[1, 0, 1][..],
    }
    .verify(&signature::RSA_PKCS1_2048_8192_SHA256, &data, &proof)
    .map_err(|_| "Chữ ký không hợp lệ.")?;
    let packages: Vec<Package> =
        serde_json::from_slice(&data).map_err(|_| "Gói tải không hợp lệ.")?;
    let mut seen = HashSet::new();
    let token = |value: &str, min| {
        (min..=200).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    for p in &packages {
        if !products
            .iter()
            .any(|known| known.id == p.id && known.version == p.version)
            || !(1..=64 * 1024 * 1024 * 1024).contains(&p.size)
            || !token(&p.drive_id, 10)
            || p.resource_key.as_deref().is_some_and(|key| !token(key, 1))
            || p.hash.len() != 64
            || !p
                .hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
            || !seen.insert(&p.id)
        {
            return Err("Gói tải không hợp lệ hoặc trùng lặp.");
        }
    }
    Ok(packages)
}
