use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use p256::ecdsa::Signature as P256Signature;
use sha2::{Digest as _, Sha256};
use tss_esapi::{
    abstraction::transient::{KeyMaterial, KeyParams, TransientKeyContext},
    interface_types::{
        algorithm::{EccSchemeAlgorithm, HashingAlgorithm},
        ecc::EccCurve,
    },
    structures::{Digest, EccScheme, Signature},
    tcti_ldr::{DeviceConfig, TctiNameConf},
    utils::PublicKey,
};
use uuid::Uuid;

use super::{DeviceKeyIdentity, p256_x963_to_spki_der};

fn path(key_id: &str) -> Result<PathBuf> {
    let id = key_id
        .strip_prefix("rcodex_tpm_")
        .context("invalid Linux device key ID")?;
    let uuid = Uuid::parse_str(id).context("invalid Linux device key ID")?;
    if uuid.to_string() != id {
        bail!("invalid Linux device key ID");
    }
    let home = std::env::var_os("RCODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".rcodex")))
        .context("cannot locate rcodex home")?;
    Ok(home.join("keys").join(id))
}

fn context() -> Result<TransientKeyContext> {
    TransientKeyContext::builder()
        .with_tcti(TctiNameConf::Device("/dev/tpmrm0".parse::<DeviceConfig>()?))
        .with_root_key_auth_size(0)
        .build()
        .context("open TPM 2.0; check /dev/tpmrm0 and device permissions")
}

fn params() -> Result<KeyParams> {
    Ok(KeyParams::Ecc {
        curve: EccCurve::NistP256,
        scheme: EccScheme::create(
            EccSchemeAlgorithm::EcDsa,
            Some(HashingAlgorithm::Sha256),
            None,
        )?,
    })
}

pub fn create() -> Result<DeviceKeyIdentity> {
    let (material, _) = context()?
        .create_key(params()?, 0)
        .context("create TPM device key")?;
    let PublicKey::Ecc { x, y } = material.public() else {
        bail!("TPM returned a non-ECC key");
    };
    let mut point = vec![4];
    for coordinate in [x, y] {
        if coordinate.len() > 32 {
            bail!("TPM returned an invalid P-256 point");
        }
        point.resize(point.len() + 32 - coordinate.len(), 0);
        point.extend_from_slice(coordinate);
    }
    let public = STANDARD.encode(p256_x963_to_spki_der(&point)?);
    let key_id = format!("rcodex_tpm_{}", Uuid::new_v4());
    let file_path = path(&key_id)?;
    let directory = file_path.parent().context("invalid key directory")?;
    fs::create_dir_all(directory)?;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file_path)
        .context("create TPM key file")?;
    let result = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec(&material)?)?;
        file.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&file_path);
    }
    result?;
    Ok(DeviceKeyIdentity {
        algorithm: "ecdsa_p256_sha256".into(),
        key_id,
        protection_class: "os_protected_nonextractable".into(),
        public_key_spki_der_base64: public,
    })
}

pub fn sign(key_id: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let material: KeyMaterial =
        serde_json::from_slice(&fs::read(path(key_id)?).context("read TPM key file")?)
            .context("parse TPM key file")?;
    let digest = Digest::try_from(Sha256::digest(payload).to_vec())?;
    let Signature::EcDsa(signature) = context()?
        .sign(material, params()?, None, digest)
        .context("sign with TPM device key")?
    else {
        bail!("TPM returned an unexpected signature");
    };
    fn scalar(value: &[u8]) -> Result<[u8; 32]> {
        if value.len() > 32 {
            bail!("TPM returned an invalid signature scalar");
        }
        let mut result = [0; 32];
        result[32 - value.len()..].copy_from_slice(value);
        Ok(result)
    }
    let signature = P256Signature::from_scalars(
        scalar(signature.signature_r().value())?,
        scalar(signature.signature_s().value())?,
    )
    .context("invalid TPM signature")?;
    Ok(signature.to_der().as_bytes().to_vec())
}

pub fn delete(key_id: &str) -> Result<()> {
    match fs::remove_file(path(key_id)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("delete TPM key file"),
    }
}
