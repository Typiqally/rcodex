# rcodex — remote control for OpenAI Codex CLI

`rcodex` is an unofficial command-line client for connecting the stock
OpenAI Codex CLI terminal UI (TUI) to a paired remote Codex host. It lets you
run the official Codex terminal locally while Codex works with the files,
shell, tools, and compute on another development machine through OpenAI's
relay.

The companion project [rclaude](https://github.com/Typiqally/rclaude) provides
remote Claude Code session access through the official Claude terminal UI and
a bounded attachment broker. Both projects follow the same publishing and
security conventions, with independent provider protocols and release versions.
See [related-project maintenance](docs/related-projects.md).

Unlike a custom web interface or SSH wrapper, `rcodex` does not replace the
`codex` executable, install a second TUI, or expose Codex App Server directly
to the public internet.

```text
stock Codex TUI
      │ authenticated loopback WebSocket
      ▼
   rcodex ───── OpenAI relay ───── paired Codex host
```

## What rcodex provides

- The familiar stock Codex CLI and terminal UI on your local Mac.
- Terminal access to a computer already paired with Codex Remote Control.
- Remote development from a selected working directory on the Codex host.
- An authenticated loopback WebSocket bridge to OpenAI's relay, with no direct
  inbound connection to the remote machine.

> [!WARNING]
> `rcodex` is unofficial experimental software. It is not affiliated with or
> supported by OpenAI. Although Codex App Server and remote terminal UI
> connections are documented, controller enrollment currently relies on
> observed, undocumented ChatGPT relay and OAuth behavior. Those interfaces can
> change or stop working without notice. Review the code before using it with
> your account.

## Current compatibility

- On macOS, the controller uses a non-exportable login Keychain key. The
  experimental Linux backend uses TPM 2.0 via `/dev/tpmrm0`; real enrollment
  with this backend has not yet been verified.
- The experimental Android backend targets Termux on Android 8 or later and
  uses Android Keystore through `app_process`. It has not yet been tested on
  an Android device or with the Remote Control service.
- Building on Linux requires the TPM2-TSS development libraries, including
  `tss2-esys` and `tss2-tctildr` (Debian/Ubuntu: `libtss2-dev` and
  `pkg-config`). The user needs access to `/dev/tpmrm0`.
- The local Codex CLI must expose the `--remote` and
  `--remote-auth-token-env` terminal options.
- The local Codex CLI and remote App Server must report the same version.
- The remote host must already be configured and online in Codex Remote
  Control.
- A ChatGPT-authenticated Codex CLI installation is required. API-key-only
  authentication is not supported.

`rcodex` does not pin a particular Codex release. It checks capabilities and
local/remote version parity at runtime, so matching future releases work
without an `rcodex` update. Mismatched releases are rejected because the
transport remains experimental; update the older Codex installation so both
versions match. See OpenAI's documentation for the supported
[App Server remote transport](https://developers.openai.com/codex/app-server)
and the official [Remote connections](https://developers.openai.com/codex/remote-connections)
workflow.

### Experimental Termux build

Install the Termux Rust toolchain, Git and Clang, then build this checkout:

```sh
pkg install rust git clang
git clone https://github.com/UN-9BOT/rcodex.git
cd rcodex
git switch feature/linux-client
cargo install --locked --path .
```

The compiled Android Keystore helper is embedded in the binary; its Java source
and regeneration script are in `android/`. Termux's `termux-open-url` opens
the enrollment authorization page. The official Codex CLI must separately be
available in Termux, signed in to ChatGPT and match the remote host version.
Codex CLI availability on Android has not been verified. This is not a claim
that enrollment, pairing, or the remote terminal works on Android yet.

### Experimental external SSH agent on Linux

This option can use a P-256 key provided by an external SSH agent, including
an Android Keystore bridge if its socket is accessible to this Linux process.
Choose a dedicated key that you have independently verified is OS-protected
and nonextractable. The SSH agent protocol does not attest those properties;
setting the confirmation below asserts them to the Remote Control service.
Do not use a normal software key. rcodex cannot verify this assertion.

Start the bridge separately and confirm `ssh-add -L` lists the selected key.
Save its public key line to `~/.ssh/rcodex-agent.pub`, then run:

```sh
export RCODEX_KEY_BACKEND=ssh-agent
export RCODEX_SSH_AGENT_KEY="$(cat ~/.ssh/rcodex-agent.pub)"
export RCODEX_SSH_KEY_NONEXTRACTABLE=1
rcodex enroll
```

`SSH_AUTH_SOCK` must remain available for signing. The selected public key is
stored in the controller key ID, so subsequent signing does not depend on the
key-selection environment variables. `rcodex unenroll` revokes the controller
but does not delete the separately managed agent key. The Pixel SSH Agent
bridge targets Pixel's AVF Linux VM; its transport on other launchers is not
verified. Remote Control acceptance of this backend has not been tested.

## Install

Install Rust, then install the latest OpenAI Codex CLI release from npm and
authenticate with ChatGPT:

```sh
npm install -g @openai/codex@latest
codex login
codex --version
cargo install --locked --path .
```

Install or update Codex on the remote host at the same time so its App Server
version matches the local CLI. See the official
[Codex CLI guide](https://developers.openai.com/codex/cli/) for platform setup
and authentication options.

## Enroll and pair

Enrollment creates a separate controller identity for `rcodex`; it does not
replace a Claude installation or another account on the remote host.

```sh
rcodex enroll
```

The command opens a browser for a short account authorization. On the remote
Codex host, obtain an eight-character pairing code:

```sh
codex remote-control pair
```

Enter that code on the controller Mac:

```sh
rcodex pair
rcodex devices
```

The hidden prompt keeps the short-lived pairing code out of shell history. You
can also pass it as an argument when using a history-free automation context.

## Run

When exactly one paired host is online:

```sh
rcodex
```

Choose a host or remote working directory explicitly:

```sh
rcodex --device ENV_ID -C /srv/project
```

Useful diagnostics:

```sh
rcodex devices
rcodex session
rcodex probe --device ENV_ID
```

## Updates and compatibility monitoring

Automatic updates are opt-in. Install a recent [GitHub CLI](https://cli.github.com/)
with `gh attestation verify` support and authenticate it with `gh auth login`,
then install this version of rcodex with `cargo install --locked --path .`.

```sh
rcodex update enable
rcodex update check
rcodex update install
rcodex update disable
rcodex update rollback
```

`enable` checks for updates at most once per day before a TUI session starts;
it does not install a background service. Checks need an online paired host.
Select a host with `rcodex --device ENV_ID update check` when several are online.
Both local and remote Codex must match a version supported by the signed release.
rcodex never upgrades either Codex installation itself.

The updater verifies GitHub build attestations for both the compatibility manifest
and binary, restricted to this repository's `release.yml` workflow, the release
tag, and GitHub-hosted runners. It also verifies size and SHA-256 before replacing
the executable atomically. Active TUI and broker sessions hold an installation
lock, so updates wait until another invocation between sessions. A successful
automatic update restarts rcodex before connecting the TUI. Network or signature
failures keep the existing binary and its version checks in place.

The previous executable is kept beside the installed binary as `rcodex.previous`.
Rollback restores it and disables automatic updates. If a new executable cannot
start, copy `~/.cargo/bin/rcodex.previous` over `~/.cargo/bin/rcodex` while no
session is running, then run `rcodex update disable`. Update settings are stored in
`${RCODEX_HOME:-~/.rcodex}/update.json`; uninstalling does not delete the backup
or installation lock file. Remove those files after uninstalling if desired.

The daily `Codex compatibility` GitHub Action compares the latest stable npm
release against the last validated release using isolated installations, remote CLI
options, generated App Server schemas, and offline contract tests. It opens one
draft evidence PR per new version or a deduplicated issue when a check fails.
Schema changes require review; unchanged schemas still require live relay testing.
The action does not change the validation baseline or approve a release.

These workflows become active after they are committed to the repository's
default branch. In repository **Settings → Actions → General → Workflow
permissions**, enable **Allow GitHub Actions to create and approve pull requests**
for the proposal workflow. The workflow never approves or merges PRs, and PRs
created with `GITHUB_TOKEN` do not automatically trigger ordinary PR CI;
offline tests run before proposal creation. See [RELEASING.md](RELEASING.md) for
the personal/live test gate and first signed release setup.

## Codex remote-control FAQ

### Can I use Codex CLI with a remote development machine?

Yes. `rcodex` keeps the official Codex CLI terminal interface on your Mac and
connects it to a compatible, paired Codex host. Commands and tools then run in
the remote working directory you select.

### Is rcodex a Codex SSH client?

No. `rcodex` connects to a host already registered with Codex Remote Control
through OpenAI's relay. For the supported SSH-based workflow, use OpenAI's
[Remote connections](https://developers.openai.com/codex/remote-connections)
documentation.

### Does rcodex include or replace the OpenAI Codex CLI?

No. The official `codex` executable must already be installed. `rcodex`
checks its version, starts its stock terminal UI, and bridges that session to
the selected remote Codex App Server.

## Uninstall and revoke

Revoke the remote controller identity, delete the Keychain key, and remove
local `rcodex` state before uninstalling:

```sh
rcodex unenroll
cargo uninstall rcodex
```

`unenroll` is safe to retry if the server already removed the identity. If it
reports a local Keychain error, keep the state file and retry instead of
deleting `~/.rcodex` manually.

## Security and data

- `rcodex` reads the stock Codex ChatGPT session from
  `${CODEX_HOME:-~/.codex}/auth.json`. It rejects files accessible by group or
  other users.
- The private controller signing key stays in the macOS login Keychain and is
  created as non-exportable. `~/.rcodex/state.json` contains public enrollment
  metadata, not access or refresh tokens.
- Each invocation generates a 256-bit bearer token for its loopback WebSocket.
  The token is passed only through the child Codex process environment, not its
  command line.
- Relay frames and reassembled messages have fixed size and concurrency limits.
- Never expose the loopback WebSocket, copy `auth.json`, commit `.env` files, or
  run `rcodex` as root.

Report vulnerabilities according to [SECURITY.md](SECURITY.md).

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo audit
```

The real Keychain integration test is ignored by default because macOS may
prompt and the test creates and deletes a login Keychain item. Run it only on a
disposable test identity or after reviewing it:

```sh
cargo test --test device_security macos_keychain_key_can_sign_but_is_not_exported -- --ignored
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [RELEASING.md](RELEASING.md) for the
full workflows.

## License and trademarks

The project is available under the [MIT License](LICENSE). OpenAI, ChatGPT, and
Codex are trademarks of their respective owners. Use of those names describes
compatibility only and does not imply endorsement.
