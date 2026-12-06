use super::{DeviceKeyIdentity, p256_x963_to_spki_der};
use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    fs::Permissions,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
};
use uuid::Uuid;

const DEX: &[u8] = include_bytes!("../../android/device-key.dex");

fn invoke(operation: &str, key_id: &str, input: &[u8]) -> Result<Vec<u8>> {
    let id = key_id
        .strip_prefix("rcodex_android_")
        .context("invalid Android device key ID")?;
    if Uuid::parse_str(id).ok().map(|id| id.to_string()).as_deref() != Some(id) {
        bail!("invalid Android device key ID");
    }
    let mut dex = tempfile::Builder::new()
        .suffix(".dex")
        .tempfile()
        .context("create Android Keystore helper")?;
    dex.write_all(DEX)
        .context("write Android Keystore helper")?;
    dex.flush()?;
    dex.as_file()
        .set_permissions(Permissions::from_mode(0o400))?;
    let mut child = Command::new("/system/bin/app_process")
        .env("CLASSPATH", dex.path())
        .arg("/system/bin")
        .arg("org.rcodex.DeviceKey")
        .arg(operation)
        .arg(key_id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start Android Keystore helper; run inside Termux")?;
    let input_result = child
        .stdin
        .take()
        .context("open Android Keystore helper stdin")?
        .write_all(input);
    let output = child
        .wait_with_output()
        .context("wait for Android Keystore helper")?;
    input_result.context("send Android Keystore request")?;
    if !output.status.success() {
        bail!("Android Keystore {operation} failed ({})", output.status);
    }
    if operation == "delete" {
        return Ok(Vec::new());
    }
    if output.stdout.len() > 1024 {
        bail!("Android Keystore response is too large");
    }
    STANDARD
        .decode(&output.stdout)
        .context("decode Android Keystore response")
}

pub fn create() -> Result<DeviceKeyIdentity> {
    let key_id = format!("rcodex_android_{}", Uuid::new_v4());
    let public = invoke("create", &key_id, &[])?;
    let valid =
        public.len() == 91 && p256_x963_to_spki_der(&public[26..]).is_ok_and(|spki| spki == public);
    if !valid {
        let _ = invoke("delete", &key_id, &[]);
        bail!("Android Keystore returned an invalid P-256 public key");
    }
    Ok(DeviceKeyIdentity {
        algorithm: "ecdsa_p256_sha256".into(),
        key_id,
        protection_class: "os_protected_nonextractable".into(),
        public_key_spki_der_base64: STANDARD.encode(public),
    })
}

pub fn sign(key_id: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let signature = invoke("sign", key_id, payload)?;
    if signature.len() < 8 || signature.len() > 72 || signature[0] != 0x30 {
        bail!("Android Keystore returned an invalid ECDSA signature");
    }
    Ok(signature)
}

pub fn delete(key_id: &str) -> Result<()> {
    invoke("delete", key_id, &[]).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::sign;
    #[test]
    fn rejects_invalid_key_id_before_calling_android() {
        let error = sign("../../other", b"challenge").unwrap_err().to_string();
        assert!(error.contains("invalid Android device key ID"), "{error}");
    }
}
