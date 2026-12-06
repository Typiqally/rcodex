#![cfg(target_os = "linux")]
use std::{
    process::{Command, Stdio},
    time::Duration,
};

#[test]
fn selected_agent_key_signs_and_is_not_removed_on_unenroll() {
    if std::env::var_os("RCODEX_SSH_TEST_CHILD").is_some() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use p256::{
            ecdsa::{Signature, VerifyingKey, signature::Verifier},
            pkcs8::DecodePublicKey,
        };
        use rcodex::device_key::{
            create_os_protected_device_key, delete_os_protected_device_key,
            sign_with_os_protected_device_key,
        };
        let identity = create_os_protected_device_key().unwrap();
        let public = STANDARD
            .decode(identity.public_key_spki_der_base64)
            .unwrap();
        let verifier = VerifyingKey::from_public_key_der(&public).unwrap();
        let payload = b"rcodex agent integration challenge";
        let signature = sign_with_os_protected_device_key(&identity.key_id, payload).unwrap();
        verifier
            .verify(payload, &Signature::from_der(&signature).unwrap())
            .unwrap();
        delete_os_protected_device_key(&identity.key_id).unwrap();
        sign_with_os_protected_device_key(&identity.key_id, payload).unwrap();
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("key");
    let socket = tmp.path().join("agent.sock");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    let mut agent = Command::new("ssh-agent")
        .args(["-D", "-a"])
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let added = Command::new("ssh-add")
        .arg(&key)
        .env("SSH_AUTH_SOCK", &socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "selected_agent_key_signs_and_is_not_removed_on_unenroll",
            "--nocapture",
        ])
        .env("RCODEX_SSH_TEST_CHILD", "1")
        .env("RCODEX_KEY_BACKEND", "ssh-agent")
        .env("RCODEX_SSH_KEY_NONEXTRACTABLE", "1")
        .env("RCODEX_SSH_AGENT_KEY", public)
        .env("SSH_AUTH_SOCK", &socket)
        .status()
        .unwrap();
    let _ = agent.kill();
    let _ = agent.wait();
    assert!(added.success());
    assert!(result.success());
}
