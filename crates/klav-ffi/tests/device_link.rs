//! Device linking through the app's engine (ADR 0029), against the real
//! server: a mode-B sign-in gets its package as soon as the other device
//! approves, and leaving the wait stops it at once.

mod common;

use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::ServerProcess;
use klav_client::device_link::DeviceLinkSlot;
use klav_client::{Home, SignupRequest, Unlocked};
use klav_core::crypto::kdf::MasterPassword;
use klav_ffi::KlavCore;
use klav_proto::auth::DeviceKind;

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "ana@example.com";

/// The signed-in laptop. Every call it makes runs on its own runtime, as
/// in its own process.
struct Laptop {
    rt: tokio::runtime::Runtime,
    account: Unlocked,
}

impl Laptop {
    fn sign_up(server: &ServerProcess, dir: &tempfile::TempDir) -> Self {
        // Never production: this test's own server, on loopback.
        assert!(
            server.url.starts_with("http://127.0.0.1:"),
            "{}",
            server.url
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test setup");
        let (account, _) = rt
            .block_on(klav_client::signup(
                &Home::at(dir.path().join("laptop")),
                SignupRequest {
                    server: server.url.clone(),
                    email: EMAIL.into(),
                    password: MasterPassword::new(PASSWORD),
                    device_name: "laptop".into(),
                    device_kind: DeviceKind::Cli,
                    invite: None,
                },
            ))
            .expect("sign-up");
        Self { rt, account }
    }

    /// Mode B: the code the laptop shows.
    fn show_code(&self) -> DeviceLinkSlot {
        self.rt
            .block_on(self.account.open_device_link())
            .expect("open a slot")
    }

    /// Waits for the new device's offer and approves it, as the person
    /// does after comparing `words`.
    fn approve(&self, slot: &DeviceLinkSlot, words: &str) {
        self.rt.block_on(async {
            for _ in 0..200 {
                let state = self
                    .account
                    .poll_device_link(slot)
                    .await
                    .expect("poll the slot");
                if state.ready {
                    assert_eq!(state.words.as_deref(), Some(words));
                    self.account
                        .approve_device_link_b(slot, &state)
                        .await
                        .expect("approve");
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("the new device's offer never arrived");
        });
    }

    /// Mode A: blocks until the server says the new device showing `qr`
    /// waits in its claim's long-poll.
    fn wait_until_claiming(&self, qr: &str) {
        self.rt.block_on(async {
            for _ in 0..400 {
                if let Ok(preview) = self.account.inspect_device_link(qr).await
                    && preview.waiting
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("the new device never waited");
        });
    }
}

/// The iPhone pastes the laptop's code (mode B), the laptop approves, and
/// only then does the iPhone's wait start: its claim must answer at once.
/// It once took the connection `submit_device_link_code` left in the pool,
/// whose driver ran on the engine's runtime, idle outside a call, and sent
/// nothing until the request's 60 s timeout ended the sign-in.
#[test]
fn a_mode_b_sign_in_gets_the_package_as_soon_as_the_other_device_approves() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let laptop = Laptop::sign_up(&server, &dir);
    let slot = laptop.show_code();

    let phone = KlavCore::new(dir.path().join("phone").display().to_string()).expect("core");
    let link = phone
        .submit_device_link_code(slot.qr_text.clone(), "iPhone".into())
        .expect("offer");
    laptop.approve(&slot, &link.words().expect("words"));

    let started = Instant::now();
    let received = link.claim();
    let took = started.elapsed();
    let received = received.expect("the package");
    assert!(took < Duration::from_secs(5), "the claim took {took:?}");
    assert_eq!(received.email, EMAIL);
    assert_eq!(received.approved_by_name, "laptop");

    phone
        .finish_device_link_login(link, PASSWORD.into(), "iPhone".into(), None)
        .expect("linked login");
    let status = phone.status();
    assert!(status.unlocked);
    assert_eq!(status.email.as_deref(), Some(EMAIL));
}

/// The Mac app makes a `KlavCore` for the one call and drops it
/// (`LiveAccounts.submitDeviceLink`): the link must not need it.
#[test]
fn a_mode_b_link_outlives_the_engine_that_submitted_it() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let laptop = Laptop::sign_up(&server, &dir);
    let slot = laptop.show_code();
    let home = dir.path().join("mac").display().to_string();

    let link = KlavCore::new(home.clone())
        .expect("core")
        .submit_device_link_code(slot.qr_text.clone(), "Mac".into())
        .expect("offer");
    laptop.approve(&slot, &link.words().expect("words"));

    let started = Instant::now();
    let received = link.claim();
    let took = started.elapsed();
    received.expect("the package");
    assert!(took < Duration::from_secs(5), "the claim took {took:?}");
    KlavCore::new(home)
        .expect("core")
        .finish_device_link_login(link, PASSWORD.into(), "Mac".into(), None)
        .expect("linked login");
}

/// Leaving the wait (`DeviceLinkJoinFlow.discard`) cancels the link from
/// another thread while `claim` blocks in the server's long-poll: the claim
/// ends at once instead of at the long-poll's answer or the link's expiry,
/// and the link is unusable afterwards.
#[test]
fn cancelling_ends_a_claim_waiting_in_its_long_poll() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let laptop = Laptop::sign_up(&server, &dir);

    let phone = KlavCore::new(dir.path().join("phone").display().to_string()).expect("core");
    let link = phone
        .start_device_link_login(server.url.clone())
        .expect("mode A");
    let qr = link.qr_text().expect("code");
    let (done, outcome) = mpsc::channel();
    let claiming = std::sync::Arc::clone(&link);
    let waiter = std::thread::spawn(move || {
        let _ = done.send(claiming.claim().map(|_| ()));
    });
    laptop.wait_until_claiming(&qr);

    let started = Instant::now();
    link.cancel();
    let ended = outcome
        .recv_timeout(Duration::from_secs(1))
        .expect("the claim still runs a second after cancelling");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(ended.is_err(), "a cancelled claim returned a package");
    waiter.join().expect("the waiting thread");

    assert!(link.qr_text().is_err());
    assert!(link.claim().is_err());
}
