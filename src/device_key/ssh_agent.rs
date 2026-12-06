use super::{DeviceKeyIdentity, p256_x963_to_spki_der};
use anyhow::{Context, Result, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

const ALGORITHM: &[u8] = b"ecdsa-sha2-nistp256";
const PREFIX: &str = "rcodex_ssh_";
const MAX_FRAME: usize = 262_144;

fn string(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    out.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}
fn read_string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    ensure!(input.len() >= 4, "truncated SSH agent response");
    let (length, rest) = input.split_at(4);
    let size = u32::from_be_bytes(length.try_into()?) as usize;
    ensure!(size <= rest.len(), "truncated SSH agent response");
    let (result, rest) = rest.split_at(size);
    *input = rest;
    Ok(result)
}
fn public_point(blob: &[u8]) -> Result<&[u8]> {
    let mut input = blob;
    ensure!(
        read_string(&mut input)? == ALGORITHM,
        "SSH agent key must be ECDSA P-256"
    );
    ensure!(
        read_string(&mut input)? == b"nistp256",
        "SSH agent key must use P-256"
    );
    let point = read_string(&mut input)?;
    ensure!(
        input.is_empty() && point.len() == 65 && point[0] == 4,
        "invalid SSH public key"
    );
    VerifyingKey::from_sec1_bytes(point).context("invalid SSH public point")?;
    Ok(point)
}
fn exchange(request: &[u8]) -> Result<Vec<u8>> {
    let socket = std::env::var_os("SSH_AUTH_SOCK").context("SSH_AUTH_SOCK is not set")?;
    let mut stream = UnixStream::connect(socket).context("connect to SSH agent")?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    stream.set_write_timeout(Some(Duration::from_secs(120)))?;
    stream.write_all(&u32::try_from(request.len())?.to_be_bytes())?;
    stream.write_all(request)?;
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    ensure!(
        size > 0 && size <= MAX_FRAME,
        "invalid SSH agent response size"
    );
    let mut response = vec![0; size];
    stream.read_exact(&mut response)?;
    Ok(response)
}
fn selected_blob() -> Result<Vec<u8>> {
    let key = std::env::var("RCODEX_SSH_AGENT_KEY")
        .context("set RCODEX_SSH_AGENT_KEY to the selected ECDSA P-256 public key")?;
    let mut fields = key.split_whitespace();
    ensure!(
        fields.next() == Some("ecdsa-sha2-nistp256"),
        "SSH agent key must be ECDSA P-256"
    );
    let encoded = fields.next().context("missing SSH public key")?;
    ensure!(encoded.len() <= 1024, "SSH public key is too large");
    let blob = STANDARD
        .decode(encoded)
        .context("invalid SSH public key encoding")?;
    public_point(&blob)?;
    Ok(blob)
}
fn blob_from_id(key_id: &str) -> Result<Vec<u8>> {
    let encoded = key_id
        .strip_prefix(PREFIX)
        .context("invalid SSH device key ID")?;
    ensure!(encoded.len() <= 1024, "SSH device key ID is too large");
    let blob = URL_SAFE_NO_PAD
        .decode(encoded)
        .context("invalid SSH device key ID")?;
    public_point(&blob)?;
    Ok(blob)
}
fn available(blob: &[u8]) -> Result<bool> {
    let response = exchange(&[11])?;
    ensure!(
        response.first() == Some(&12),
        "SSH agent refused key listing"
    );
    let mut input = &response[1..];
    ensure!(input.len() >= 4, "truncated SSH agent key listing");
    let count = u32::from_be_bytes(input[..4].try_into()?);
    input = &input[4..];
    ensure!(count <= 2048, "too many SSH agent keys");
    let mut found = false;
    for _ in 0..count {
        let key = read_string(&mut input)?;
        read_string(&mut input)?;
        found |= key == blob;
    }
    ensure!(input.is_empty(), "invalid SSH agent key listing");
    Ok(found)
}
pub fn create() -> Result<DeviceKeyIdentity> {
    ensure!(
        std::env::var("RCODEX_SSH_KEY_NONEXTRACTABLE").as_deref() == Ok("1"),
        "set RCODEX_SSH_KEY_NONEXTRACTABLE=1 only after verifying the selected key is OS-protected and nonextractable"
    );
    let blob = selected_blob()?;
    ensure!(
        available(&blob)?,
        "selected public key was not found in SSH agent"
    );
    Ok(DeviceKeyIdentity {
        algorithm: "ecdsa_p256_sha256".into(),
        key_id: format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&blob)),
        protection_class: "os_protected_nonextractable".into(),
        public_key_spki_der_base64: STANDARD.encode(p256_x963_to_spki_der(public_point(&blob)?)?),
    })
}
fn scalar(input: &[u8]) -> Result<[u8; 32]> {
    ensure!(
        !input.is_empty() && input[0] & 0x80 == 0,
        "invalid SSH signature scalar"
    );
    let value = if input.len() > 1 && input[0] == 0 {
        ensure!(input[1] & 0x80 != 0, "noncanonical SSH signature scalar");
        &input[1..]
    } else {
        input
    };
    ensure!(value.len() <= 32, "invalid SSH signature scalar");
    let mut result = [0; 32];
    result[32 - value.len()..].copy_from_slice(value);
    Ok(result)
}
pub fn sign(key_id: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let blob = blob_from_id(key_id)?;
    ensure!(
        payload.len() <= MAX_FRAME,
        "SSH agent signing payload too large"
    );
    let mut request = vec![13];
    string(&mut request, &blob)?;
    string(&mut request, payload)?;
    request.extend_from_slice(&0u32.to_be_bytes());
    let response = exchange(&request)?;
    ensure!(response.first() == Some(&14), "SSH agent refused to sign");
    let mut outer = &response[1..];
    let mut inner = read_string(&mut outer)?;
    ensure!(
        outer.is_empty() && read_string(&mut inner)? == ALGORITHM,
        "unexpected SSH signature format"
    );
    let mut pair = read_string(&mut inner)?;
    ensure!(inner.is_empty(), "unexpected SSH signature data");
    let r = scalar(read_string(&mut pair)?)?;
    let s = scalar(read_string(&mut pair)?)?;
    ensure!(pair.is_empty(), "unexpected SSH signature data");
    let signature = Signature::from_scalars(r, s).context("invalid SSH signature")?;
    VerifyingKey::from_sec1_bytes(public_point(&blob)?)?
        .verify(payload, &signature)
        .context("SSH agent returned an invalid signature")?;
    Ok(signature.to_der().as_bytes().to_vec())
}
pub fn delete(key_id: &str) -> Result<()> {
    blob_from_id(key_id)?;
    Ok(())
}
