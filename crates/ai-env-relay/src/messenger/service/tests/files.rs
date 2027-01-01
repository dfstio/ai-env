//! Files, on their way in and out.
use super::*;

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use ai_env_messenger::limits::{transfer_s, FILE_BYTES_PER_DAY, FILE_DAY_MIN, PIECE, UPLOAD_S};
use ai_env_messenger::wire::{Uploaded, Uploads};
use hyper::body::{Body as HttpBody, Frame};
use tokio::sync::mpsc;

use crate::messenger::places::TRANSFERS;
use crate::test_aws::until;

/// A body that the test feeds.
struct Fed(mpsc::Receiver<Bytes>);

impl HttpBody for Fed {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|bytes| bytes.map(|bytes| Ok(Frame::data(bytes))))
    }
}

/// A body of `size` bytes, as `content-length` says, and where they come from.
fn feed(size: usize) -> (mpsc::Sender<Bytes>, Arriving) {
    let (to, from) = mpsc::channel(1);
    (to, Arriving::new(size as u64, Fed(from)))
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes))
}

impl Rig {
    /// Announces an upload, and gives its id.
    async fn announce(&self, caller: &Caller, name: &str, size: u64, sha256: &str) -> Result<String, Refused> {
        let file = json!({"name": name, "size": size, "sha256": sha256});
        let before = self.now();
        let answer = self.ask(caller, Route::Files, json!({"files": [file]})).await?;
        let up: Uploads = serde_json::from_value(answer).expect("uploads");
        assert!(up.uploads.len() == 1 && (before + UPLOAD_S..=self.now() + UPLOAD_S).contains(&up.uploads[0].expires_at), "{up:?}");
        Ok(up.uploads[0].upload.clone())
    }

    /// Brings the bytes of an upload, a few at a time.
    async fn bring(&self, caller: &Caller, upload: &str, bytes: &[u8]) -> Result<(), Refused> {
        let (to, body) = feed(bytes.len());
        let bytes = Bytes::copy_from_slice(bytes);
        tokio::spawn(async move {
            for at in (0..bytes.len()).step_by(10_000) {
                let _ = to.send(bytes.slice(at..bytes.len().min(at + 10_000))).await;
            }
        });
        self.put(caller, upload, body).await
    }

    async fn put(&self, caller: &Caller, upload: &str, body: Arriving) -> Result<(), Refused> {
        let answer = self.service.upload(caller, upload.parse().expect("an id"), body).await?;
        assert_eq!(serde_json::from_slice::<Uploaded>(&answer.bytes).expect("json").upload, upload);
        Ok(())
    }

    /// Uploads `bytes` as an agent does, and gives the upload's id.
    async fn upload(&self, caller: &Caller, name: &str, bytes: &[u8]) -> String {
        let upload = self.announce(caller, name, bytes.len() as u64, &sha(bytes)).await.expect("a place");
        self.bring(caller, &upload, bytes).await.expect("it is there");
        upload
    }

    /// A file as its receiver gets it: what it is, and the bytes until they ended.
    pub(super) async fn fetch(&self, caller: &Caller, number: u64, k: u32) -> Result<(FileInfo, Vec<u8>), Refused> {
        let mut leaving = self.service.download(caller, number, k, CancellationToken::new()).await?;
        let mut bytes = Vec::new();
        while let Some(piece) = leaving.next.recv().await {
            assert!((1..=PIECE).contains(&piece.len()));
            leaving.moved.left(piece.len());
            bytes.extend_from_slice(&piece);
            if bytes.len() as u64 == leaving.size {
                break;
            }
        }
        let [(name, what)] = &leaving.headers[..] else { panic!("one header") };
        assert_eq!(*name, "ai-env-msg-file");
        Ok((FileInfo::from_header(what).expect("what it is"), bytes))
    }

    /// How the last transfer ended, once it has.
    fn ends(&self) -> Vec<(String, String, u64)> {
        let text = |line: &Value, name: &str| line[name].as_str().expect("a text").to_string();
        self.log("transfer").iter().map(|line| (text(line, "way"), text(line, "end"), line["bytes"].as_u64().expect("a number"))).collect()
    }

    async fn last_end(&self) -> (String, String, u64) {
        // Its place is given back after its line was written.
        until(|| self.taken() == 0).await;
        self.ends().pop().expect("a transfer")
    }

    /// Transfers now, places that are kept included.
    fn taken(&self) -> usize {
        self.service.0.transfers.count()
    }

    /// What the bucket holds of uploads.
    fn uploads(&self) -> Vec<String> {
        self.cloud.objects("upload/")
    }
}

fn end(way: &str, end: &str, bytes: usize) -> (String, String, u64) {
    (way.into(), end.into(), bytes as u64)
}

/// A file's bytes with `inside` somewhere in the middle.
fn text_file(bytes: usize, inside: &str) -> Vec<u8> {
    let line = "one line of a long and harmless text\n";
    let half = line.repeat(bytes / line.len() / 2 + 1);
    format!("{half}{inside}\n{half}").into_bytes()
}

/// `size` bytes of harmless lines, with `inside` at `at`.
fn text_with(size: usize, at: usize, inside: &[u8]) -> Vec<u8> {
    let mut text: Vec<u8> = "some words on a line\n".bytes().cycle().take(size).collect();
    text[at..at + inside.len()].copy_from_slice(inside);
    text
}

#[tokio::test(start_paused = true)]
async fn a_file_is_brought_copied_and_given() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let (text, picture) = (text_file(300_000, "end"), [&b"\x89PNG\r\n\x1a\n\0"[..], password_line().as_bytes()].concat());
    let files = vec![rig.upload(&lead, "report.md", &text).await, rig.upload(&lead, "a b.png", &picture).await];
    let message = NewMessage { files, ..new(&["vm-1"], "") };
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    let got = rig.ask(&vm, Route::Message(1), Value::Null).await.expect("the message");
    let expected = json!([{"index": 1, "name": "report.md", "size": text.len(), "sha256": sha(&text)}, {"index": 2, "name": "a b.png", "size": picture.len(), "sha256": sha(&picture)}]);
    assert_eq!(got["files"], expected);
    for (caller, k, bytes) in [(&vm, 1, &text), (&vm, 2, &picture), (&lead, 2, &picture)] {
        let (file, got) = rig.fetch(caller, 1, k).await.expect("the file");
        assert_eq!(json!(file), expected[k as usize - 1]);
        assert!(got == *bytes);
        assert_eq!(rig.last_end().await, end("out", "done", bytes.len()));
    }
    for k in [0, 3, u32::MAX] {
        assert_eq!(code(rig.fetch(&vm, 1, k).await), Some(Code::NoSuchMessage));
    }
    // Its entry is written before the first byte: no file without it, and nothing of it waits where the others' entries do.
    rig.recorded().await;
    rig.cloud.trouble(Of::S3, "PUT record/", Trouble::HangUp, 1_000);
    assert_eq!(code(rig.fetch(&vm, 1, 1).await), Some(Code::StoreFault));
    assert_eq!(rig.service.numbers().waiting, 0);
    rig.cloud.trouble_ends();
    rig.recorded().await;
    let id = record::message_id("lead", &message.id);
    let kept = rig.record_of(&id);
    // The second in the name is the clock's at the entry: under a paused clock it can be later than the first one.
    assert!(kept.contains(&"file-1".to_string()) && kept.iter().any(|k| k.starts_with("step-vm-1-1-") && k.ends_with("-fetched-2.json")), "{kept:?}");
    assert_eq!(rig.log("fetched").len(), 3);
    let lines = rig.log("transfer");
    let first = &lines[0];
    assert_eq!((&first["way"], &first["name"], &first["upload"], &first["bytes"], &first["end"]), (&json!("in"), &json!("lead"), &json!(message.files[0]), &json!(text.len()), &json!("done")));
    assert!(first["ms"].as_u64().is_some(), "{first}");
    let given = &lines[2];
    assert_eq!((&given["way"], &given["name"], &given["id"], &given["number"], &given["file"]), (&json!("out"), &json!("vm-1"), &json!(id), &json!(1), &json!(1)));
    let said = json!(lines).to_string();
    assert!(!said.contains("report.md") && !said.contains(&sha(&text)), "neither a file's name nor its hash: {said}");
    // The same request again copies nothing.
    let calls = rig.cloud.calls().len();
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    assert!(rig.cloud.calls()[calls..].iter().all(|call| !call.starts_with("S3 COPY")));
    assert!(!rig.cloud.calls().iter().any(|call| call.starts_with("S3 GET upload/")), "no upload is read again");
}

/// S3 never has the whole of a file that holds a secret, wherever it stands.
#[tokio::test(start_paused = true)]
async fn nothing_is_kept_of_a_file_with_a_secret() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1"]).await;
    let (secret, token) = (format!("\n{}\n", password_line()).into_bytes(), token_head().into_bytes());
    let size = 3 * PIECE + 5_000;
    let mut zero = text_with(size, 2 * PIECE, &secret);
    zero[PIECE] = 0;
    let end_of = |with: &[u8]| text_with(size, size - with.len(), with);
    let cases = [
        ("in the first piece", text_with(size, 100, &secret)),
        ("across two pieces", text_with(size, 2 * PIECE - 9, &secret)),
        ("in the last piece", text_with(size, size - 1_000, &secret)),
        ("as its last bytes", end_of(secret.trim_ascii_end())),
        ("behind a zero byte that is not at the beginning", zero),
        ("in a file of one piece", secret.clone()),
        ("in Latin-1", [b"caf\xe9\n".to_vec(), text_with(size, 2 * PIECE, &secret)].concat()),
        ("a token across two pieces", text_with(size, PIECE - 30, &token)),
        ("a token as its last bytes", end_of(&token)),
    ];
    for (what, file) in cases {
        let upload = rig.announce(&lead, "notes.txt", file.len() as u64, &sha(&file)).await.expect("a place");
        let refused = rig.bring(&lead, &upload, &file).await.expect_err(what);
        assert_eq!((refused.code, refused.text.starts_with("The file holds a")), (Code::SecretFound, true), "{what}: {refused:?}");
        let (way, ended, bytes) = rig.last_end().await;
        assert_eq!((way.as_str(), ended.as_str(), bytes <= file.len() as u64), ("in", "secret", true), "{what}");
        assert!(rig.uploads().is_empty(), "{what}");
        let message = NewMessage { files: vec![upload], ..new(&["vm-1"], "see the file") };
        assert_eq!(code(rig.send(&lead, &message).await), Some(Code::FileMissing), "{what}");
    }
    assert!(!rig.log_text().contains("DB_PASSWORD"));
    // A zero byte among the first 8,192 says that it is no text.
    for (at, passes) in [(8_191, true), (8_192, false)] {
        let mut file = text_with(size, 2 * PIECE, &secret);
        file[at] = 0;
        let upload = rig.announce(&lead, "notes.bin", file.len() as u64, &sha(&file)).await.expect("a place");
        assert_eq!(rig.bring(&lead, &upload, &file).await.is_ok(), passes, "{at}");
    }
}

/// The bytes have to be the announced ones, of this name, and in time.
#[tokio::test(start_paused = true)]
async fn an_upload_takes_what_was_announced_and_nothing_else() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let file = text_file(200_000, "end");
    let mut other = file.clone();
    other[150_000] ^= 1;
    let upload = rig.announce(&lead, "a.txt", file.len() as u64, &sha(&file)).await.expect("a place");
    let refused = |result| assert_eq!(code(result), Some(Code::FileMissing));
    refused(rig.bring(&lead, &upload, &other).await);
    assert_eq!(rig.last_end().await, end("in", "store", file.len()), "S3 compares the hash");
    let calls = rig.cloud.calls().iter().filter(|call| call.starts_with("S3 ")).count();
    refused(rig.bring(&lead, &upload, &file[1..]).await);
    refused(rig.bring(&lead, &upload, &[&file[..], b"x"].concat()).await);
    refused(rig.bring(&vm, &upload, &file).await);
    refused(rig.bring(&lead, &uuid::Uuid::now_v7().to_string(), &file).await);
    assert_eq!(rig.cloud.calls().iter().filter(|call| call.starts_with("S3 ")).count(), calls, "S3 hears nothing of those");
    // Fewer or more bytes than the request itself promised.
    let (to, body) = feed(file.len());
    let (_, sent) = tokio::join!(async { to.send(Bytes::copy_from_slice(&file[..100_000])).await.expect("taken"); drop(to) }, rig.put(&lead, &upload, body));
    assert!(sent.is_err());
    assert_eq!(rig.last_end().await, end("in", "cut", PIECE), "what makes no piece is not counted");
    let (to, body) = feed(file.len());
    let long = Bytes::from([&file[..], b"x"].concat());
    let (_, sent) = tokio::join!(async { let _ = to.send(long).await; }, rig.put(&lead, &upload, body));
    assert!(sent.is_err());
    assert!(rig.uploads().is_empty());
    // An hour long, and also again when the answer was lost.
    rig.pass(UPLOAD_S - 60).await;
    assert_eq!(rig.bring(&lead, &upload, &file).await, Ok(()));
    assert_eq!(rig.bring(&lead, &upload, &file).await, Ok(()));
    assert_eq!(rig.last_end().await, end("in", "done", file.len()));
    rig.pass(61).await;
    refused(rig.bring(&lead, &upload, &file).await);
    // What lies there is something else: the caller is told after its last byte.
    let theirs = rig.announce(&lead, "b.txt", file.len() as u64, &sha(&file)).await.expect("a place");
    rig.cloud.lay(&record::upload_key("lead", &theirs), b"other");
    refused(rig.bring(&lead, &theirs, &file).await);
    assert_eq!(rig.last_end().await, end("in", "store", file.len()));
    let message = NewMessage { files: vec![theirs], ..new(&["vm-1"], "see the file") };
    assert_eq!(code(rig.send(&lead, &message).await), Some(Code::FileMissing));
}

/// Whatever S3 or the table does, the same upload can be brought again.
#[tokio::test(start_paused = true)]
async fn an_upload_can_be_brought_again_after_any_fault() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1"]).await;
    let file = text_file(300_000, "end");
    for trouble in [
        Trouble::Status(500, "InternalError"),
        Trouble::Status(403, "AccessDenied"),
        Trouble::Early(500, "InternalError"),
        Trouble::Early(403, "AccessDenied"),
        Trouble::Throttle,
        Trouble::HangUp,
        Trouble::Lost,
        Trouble::Garbage,
        // S3 stops reading: 30 s.
        Trouble::Deaf,
    ] {
        let upload = rig.announce(&lead, "a.txt", file.len() as u64, &sha(&file)).await.expect("a place");
        rig.cloud.trouble(Of::S3, "S3 PUT upload/", trouble.clone(), 1);
        let began = Instant::now();
        assert_eq!(code(rig.bring(&lead, &upload, &file).await), Some(Code::StoreFault), "{trouble:?}");
        assert_eq!(began.elapsed() >= Duration::from_secs(30), trouble == Trouble::Deaf, "{trouble:?}");
        let (_, ended, _) = rig.last_end().await;
        assert_eq!(ended, "store", "{trouble:?}");
        assert_eq!(rig.bring(&lead, &upload, &file).await, Ok(()), "{trouble:?}");
        assert!(rig.cloud.object(&record::upload_key("lead", &upload)) == Some(file.clone()));
    }
    // S3 stops while the caller has more than all buffers take: it is not the caller who is slow.
    let large = vec![0; 3_000_000];
    let upload = rig.announce(&lead, "a.bin", large.len() as u64, &sha(&large)).await.expect("a place");
    rig.cloud.trouble(Of::S3, "S3 PUT upload/", Trouble::Deaf, 1);
    assert_eq!(code(rig.bring(&lead, &upload, &large).await), Some(Code::StoreFault));
    let (_, ended, bytes) = rig.last_end().await;
    assert!(ended == "store" && bytes < large.len() as u64, "{ended} {bytes}");
    // The bytes are there and the table does not say so: no message can have them yet.
    let upload = rig.announce(&lead, "a.txt", file.len() as u64, &sha(&file)).await.expect("a place");
    rig.cloud.trouble(Of::Table, "UpdateItem UPLOAD#", Trouble::HangUp, 3);
    assert_eq!(code(rig.bring(&lead, &upload, &file).await), Some(Code::StoreFault));
    assert_eq!(rig.last_end().await.1, "store");
    let message = NewMessage { files: vec![upload.clone()], ..new(&["vm-1"], "see the file") };
    assert_eq!(code(rig.send(&lead, &message).await), Some(Code::FileMissing));
    assert_eq!(rig.bring(&lead, &upload, &file).await, Ok(()));
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
}

/// A file with one receiver, and who may have it.
async fn sent_file(rig: &Rig, file: &[u8]) -> (Caller, Caller) {
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let message = NewMessage { files: vec![rig.upload(&lead, "a.bin", file).await], ..new(&["vm-1"], "see the file") };
    assert_eq!(rig.send(&lead, &message).await, Ok(1));
    (lead, vm)
}

/// Before the first byte a fault of S3 is an answer. Later the caller's connection ends.
#[tokio::test(start_paused = true)]
async fn a_download_that_breaks_off_ends_the_callers_connection() {
    let rig = Rig::new().await;
    let file = vec![0; 500_000];
    let (_, vm) = sent_file(&rig, &file).await;
    for trouble in [Trouble::Status(500, "InternalError"), Trouble::Early(403, "AccessDenied"), Trouble::Throttle, Trouble::HangUp, Trouble::Garbage, Trouble::Deaf] {
        rig.cloud.trouble(Of::S3, "S3 GET record/", trouble.clone(), 1);
        let steps = rig.log("fetched").len();
        assert_eq!(code(rig.fetch(&vm, 1, 1).await), Some(Code::StoreFault), "{trouble:?}");
        assert_eq!(rig.last_end().await, end("out", "store", 0), "{trouble:?}");
        assert_eq!(rig.log("fetched").len(), steps, "nothing was given out");
    }
    for (trouble, seconds) in [(Trouble::Cut, 0), (Trouble::Stall, 30)] {
        rig.cloud.trouble(Of::S3, "S3 GET record/", trouble.clone(), 1);
        let (cut, began) = (CancellationToken::new(), Instant::now());
        let mut leaving = rig.service.download(&vm, 1, 1, cut.clone()).await.expect("it began");
        let mut bytes = 0;
        let taking = async {
            while let Some(piece) = tokio::select! { piece = leaving.next.recv() => piece, () = cut.cancelled() => None } {
                leaving.moved.left(piece.len());
                bytes += piece.len();
            }
        };
        tokio::time::timeout(Duration::from_secs(600), taking).await.expect("an end");
        assert!(cut.is_cancelled() && bytes <= file.len() / 2, "{trouble:?}: {bytes}");
        assert_eq!(began.elapsed().as_secs() / 30, seconds / 30, "{trouble:?}");
        assert_eq!(rig.taken(), 1, "its place is free after its connection");
        drop(leaving);
        assert_eq!(rig.last_end().await, end("out", "store", bytes), "{trouble:?}");
    }
    assert!(rig.fetch(&vm, 1, 1).await.expect("the file").1 == file);
}

/// A large file is hours on its way: the owner does not wait for its end when he takes something back.
#[tokio::test(start_paused = true)]
async fn a_download_ends_when_the_owner_takes_something_back() {
    let rig = Rig::new().await;
    let file = vec![0; 20_000_000];
    let (_, vm) = sent_file(&rig, &file).await;
    let good = rig.house.keys().expect("both lists");
    let ring = |kid: &str| Arc::new(AgentKey { entries: vec![], ring: vec![RingKey { kid: kid.into(), ..good.0.ring[0].clone() }] });
    let revoked = |jti: &str| Arc::new(AgentRevoked { entries: vec![], revoked: Revoked::new(&[RevokedEntry { jti: Some(jti.into()), exp: Some(vm.exp), kid: None }]) });
    let switch = |on: bool| rig.cloud.put("CONTROL", "SWITCH", json!({"on": on, "at": rig.now()}));
    let blocked = |name: &str| rig.cloud.put("CONTROL", name, json!({"at": rig.now(), "released": 0}));
    type Change<'a> = (&'a str, Box<dyn Fn() + 'a>, bool);
    let changes: [Change; 8] = [
        ("nothing", Box::new(|| ()), false),
        ("another name is blocked", Box::new(|| blocked("NAME#vm-7")), false),
        ("another token is revoked", Box::new(|| *lock(&rig.house.keys) = Some((Arc::clone(&good.0), revoked("another")))), false),
        ("its token is revoked", Box::new(|| *lock(&rig.house.keys) = Some((Arc::clone(&good.0), revoked(&vm.jti)))), true),
        ("its key is gone", Box::new(|| *lock(&rig.house.keys) = Some((ring("another-key"), Arc::clone(&good.1)))), true),
        ("the lists are gone", Box::new(|| *lock(&rig.house.keys) = None), true),
        ("it is switched off", Box::new(|| switch(false)), true),
        // The last: nothing lets this token in again.
        ("it is blocked", Box::new(|| blocked("NAME#vm-1")), true),
    ];
    for (what, change, ends) in changes {
        let cut = CancellationToken::new();
        let mut leaving = rig.service.download(&vm, 1, 1, cut.clone()).await.expect("it began");
        change();
        // The caller takes a little all the time, so that it is not too slow.
        for _ in 0..15 {
            tokio::select! {
                piece = leaving.next.recv() => leaving.moved.left(piece.expect("a piece").len()),
                () = cut.cancelled() => break,
            }
            rig.pass(1).await;
        }
        assert_eq!(cut.is_cancelled(), ends, "{what}");
        drop(leaving);
        assert_eq!(rig.last_end().await.1, if ends { "owner" } else { "cut" }, "{what}");
        *lock(&rig.house.keys) = Some(good.clone());
        switch(true);
        rig.pass(1).await;
    }
}

/// A newer token of its name takes nothing from it, and the orderly end of the relay lets it go on as long as that lasts.
#[tokio::test(start_paused = true)]
async fn a_download_goes_on_beside_a_newer_token_and_an_orderly_end() {
    let rig = Rig::new().await;
    let (_, vm) = sent_file(&rig, &vec![0; 20_000_000]).await;
    let cut = CancellationToken::new();
    let mut leaving = rig.service.download(&vm, 1, 1, cut.clone()).await.expect("it began");
    rig.service.admit(rig.token("vm-1", &["lead"], NOW + 5), Route::Present).await.expect("a newer one");
    rig.service.end().await;
    for _ in 0..15 {
        leaving.moved.left(leaving.next.recv().await.expect("a piece").len());
        rig.pass(1).await;
    }
    assert!(!cut.is_cancelled());
}

/// Who sends or takes nothing for 30 s, and who takes too long in all.
#[tokio::test(start_paused = true)]
async fn a_slow_caller_loses_its_place() {
    let rig = Rig::new().await;
    let file = vec![0; 1_000_000];
    let (lead, vm) = sent_file(&rig, &file).await;
    let all = Duration::from_secs(transfer_s(file.len() as u64));
    assert_eq!(all, Duration::from_secs(130));
    let about = |began: Instant, seconds: u64| {
        let took = began.elapsed().as_secs();
        assert!((seconds..seconds + 5).contains(&took), "{took} s, not {seconds}");
    };
    // `every`: one piece of 50,000 bytes comes, or leaves, that often.
    for (every, ends_after) in [(31, 30), (20, 130)] {
        let upload = rig.announce(&lead, "b.bin", file.len() as u64, &sha(&file)).await.expect("a place");
        let (to, body) = feed(file.len());
        let feeding = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(every)).await;
                if to.send(Bytes::from_static(&[0; 50_000])).await.is_err() {
                    break;
                }
            }
        });
        let began = Instant::now();
        assert_eq!(code(rig.put(&lead, &upload, body).await), Some(Code::StoreFault));
        about(began, ends_after);
        assert_eq!(rig.last_end().await.1, "slow");
        feeding.await.expect("no panic");
        assert!(!rig.uploads().iter().any(|key| key.contains(&upload)));

        let (cut, began) = (CancellationToken::new(), Instant::now());
        let mut leaving = rig.service.download(&vm, 1, 1, cut.clone()).await.expect("it began");
        let taking = async {
            loop {
                tokio::time::sleep(Duration::from_secs(every)).await;
                leaving.next.recv().await.expect("a piece");
                leaving.moved.left(50_000);
            }
        };
        tokio::select! {
            () = cut.cancelled() => {}
            () = taking => {}
            () = tokio::time::sleep(Duration::from_secs(600)) => panic!("no end"),
        }
        about(began, ends_after);
        drop(leaving);
        assert_eq!(rig.last_end().await.1, "slow");
    }
}

/// Four at once, one of each name, and a place for a while for who announced a file.
#[tokio::test(start_paused = true)]
async fn there_are_four_places_and_one_for_each_name() {
    let rig = Rig::new().await;
    let file = vec![0; 200_000];
    let (lead, vm) = sent_file(&rig, &file).await;
    let hash = sha(&file);
    let mut names = Vec::new();
    for n in 2..=6 {
        names.push(rig.caller(&format!("vm-{n}"), &["lead"]).await);
    }
    // Three run: two in, one out.
    let mut running = Vec::new();
    for caller in &names[..2] {
        let upload = rig.announce(caller, "b.bin", 200_000, &hash).await.expect("a place");
        let (to, body) = feed(file.len());
        let (service, caller, id) = (rig.service.clone(), caller.clone(), upload.parse().expect("an id"));
        running.push((to, tokio::spawn(async move { service.upload(&caller, id, body).await.map(|_| ()) })));
    }
    let leaving = rig.service.download(&vm, 1, 1, CancellationToken::new()).await.expect("it began");
    assert_eq!(rig.taken(), 3);
    let began = rig.now();
    let busy = |refused: Option<Refused>| {
        let refused = refused.expect("no place");
        assert_eq!(refused.code, Code::Busy);
        // The clock may move a little while the others are at work.
        assert!(refused.until.is_some_and(|until| (began + 5..began + 20).contains(&until)), "{refused:?}");
    };
    // Those names have theirs.
    busy(rig.announce(&names[0], "c.bin", 5, &hash).await.err());
    busy(rig.fetch(&vm, 1, 1).await.err());
    busy(rig.announce(&vm, "c.bin", 5, &hash).await.err());
    // The fourth is kept for an upload, and its name cannot use it for anything else. A second announcement keeps it anew.
    let upload = rig.announce(&names[2], "c.bin", 200_000, &hash).await.expect("a place");
    busy(rig.fetch(&names[2], 1, 1).await.err());
    busy(rig.announce(&names[3], "d.bin", 200_000, &hash).await.err());
    busy(rig.fetch(&lead, 1, 1).await.err());
    let calls = rig.cloud.calls().len();
    let nobodys = uuid::Uuid::now_v7().to_string();
    busy(rig.put(&names[3], &nobodys, feed(5).1).await.err());
    assert_eq!(rig.cloud.calls().len(), calls, "it is said before anything is asked");
    assert!(rig.cloud.items("DAY#vm-5").is_empty(), "and costs nothing of the day");
    assert_eq!(rig.taken(), TRANSFERS);
    rig.bring(&names[2], &upload, &file).await.expect("it is there");
    assert_eq!(rig.taken(), 3);
    // A place that was kept for nobody ends after 10 s.
    rig.announce(&names[2], "e.bin", 200_000, &hash).await.expect("a place");
    tokio::time::sleep(Duration::from_secs(8)).await;
    busy(rig.announce(&names[3], "d.bin", 200_000, &hash).await.err());
    // Whose transfers run has to send something now and then.
    for (to, _) in &running {
        to.send(Bytes::from_static(&[0; 1_000])).await.expect("taken");
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let late = rig.announce(&names[3], "d.bin", 200_000, &hash).await.expect("a place");
    busy(rig.bring(&names[2], &upload, &file).await.err());
    rig.bring(&names[3], &late, &file).await.expect("it is there");
    // One whose caller goes away is free at once, and S3 has nothing of it.
    for (n, (to, task)) in running.into_iter().enumerate() {
        task.abort();
        let _ = task.await;
        until(|| rig.taken() == 2 - n).await;
        drop(to);
    }
    drop(leaving);
    assert_eq!(rig.last_end().await, end("out", "cut", 0));
    assert_eq!(rig.ends().iter().filter(|(way, ended, _)| way == "in" && ended == "cut").count(), 2);
    assert_eq!(rig.uploads().len(), 3);
}

/// Four files that go nowhere, and the messages have all their connections and places.
#[tokio::test(start_paused = true)]
async fn transfers_keep_no_message_waiting() {
    let rig = Rig::new().await;
    let file = vec![0; 1_000_000];
    let lead = rig.caller("lead", &["vm-1"]).await;
    rig.cloud.trouble(Of::S3, "S3 PUT upload/", Trouble::Deaf, 1_000);
    let mut running = Vec::new();
    for n in 2..2 + TRANSFERS {
        let caller = rig.caller(&format!("vm-{n}"), &["lead"]).await;
        let upload = rig.announce(&caller, "b.bin", file.len() as u64, &sha(&file)).await.expect("a place");
        let (to, body) = feed(file.len());
        let (service, bytes) = (rig.service.clone(), Bytes::from(file.clone()));
        running.push(tokio::spawn(async move { tokio::join!(service.upload(&caller, upload.parse().expect("an id"), body), to.send(bytes)).0.map(|_| ()) }));
    }
    until(|| rig.cloud.calls().iter().filter(|call| call.starts_with("S3 PUT upload/")).count() == TRANSFERS).await;
    let asked = Instant::now();
    assert_eq!(rig.send(&lead, &new(&["vm-1"], &"\u{1}".repeat(TEXT_MAX))).await, Ok(1));
    assert!(asked.elapsed() < Duration::from_secs(30) && running.iter().all(|task| !task.is_finished()), "{:?}", asked.elapsed());
    assert_eq!((rig.taken(), rig.service.0.room.free()), (TRANSFERS, 3 * 1_048_576));
    for task in running {
        assert_eq!(code(task.await.expect("no panic")), Some(Code::StoreFault));
    }
}

#[tokio::test(start_paused = true)]
async fn a_file_that_is_not_what_it_should_be_sends_nothing() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let damaged = rig.upload(&lead, "a.txt", b"plain").await;
    let theirs = rig.upload(&vm, "a.txt", b"plain").await;
    let never = rig.announce(&lead, "a", 5, &"0a".repeat(32)).await.expect("a place");
    // It lies there, and nobody searched it.
    let unseen = rig.announce(&lead, "a", 5, &sha(b"plain")).await.expect("a place");
    rig.cloud.lay(&record::upload_key("lead", &unseen), b"plain");
    let good = rig.upload(&lead, "a.txt", b"plain").await;
    // What was announced is not what lies there.
    rig.cloud.put("UPLOAD#lead", &damaged, json!({"file": "a.txt", "size": 5, "sha256": "0b".repeat(32), "ttl": NOW + 1_000, "found": ""}));
    let cases = [
        ("another hash", damaged),
        ("somebody else's", theirs),
        ("never brought", never),
        ("brought by nobody", unseen),
        ("nobody's", uuid::Uuid::now_v7().to_string()),
    ];
    for (what, upload) in cases {
        let refused = rig.send(&lead, &NewMessage { files: vec![good.clone(), upload], ..new(&["vm-1"], "see the files") }).await.expect_err(what);
        assert_eq!(refused.code, Code::FileMissing, "{what}");
    }
    assert_eq!((rig.states("vm-1").len(), rig.cloud.objects("record/").iter().filter(|key| key.ends_with("message.json")).count()), (0, 0));
}

/// A name has its bytes a day, and small files have an end too: no more than 10,000.
#[tokio::test(start_paused = true)]
async fn a_name_has_its_bytes_a_day() {
    let rig = Rig::new().await;
    let vm = rig.caller("vm-1", &["lead"]).await;
    let hash = "0a".repeat(32);
    for n in 0..10 {
        rig.announce(&vm, &n.to_string(), FILE_BYTES_PER_DAY / 10 - 5_000, &hash).await.expect("a place");
    }
    let refused = rig.announce(&vm, "a", 1, &hash).await.expect_err("used up");
    assert_eq!((refused.code, refused.until), (Code::FilesUsedUp, Some(NOW / 86_400 * 86_400 + 86_400)));
    assert_eq!(rig.taken(), 0, "its place is given back");
    let small = rig.caller("vm-2", &["lead"]).await;
    rig.announce(&small, "a", 1, &hash).await.expect("a place");
    assert_eq!(rig.cloud.items("DAY#vm-2")[0].1["bytes"].as_u64(), Some(FILE_BYTES_PER_DAY / 10_000));
    assert_eq!(FILE_DAY_MIN, FILE_BYTES_PER_DAY / 10_000);
    let two = json!({"files": [{"name": "a", "size": 5, "sha256": hash}, {"name": "b", "size": 5, "sha256": hash}]});
    assert_eq!(code(rig.ask(&small, Route::Files, two).await), Some(Code::BadRequest), "one at a time");
}

/// One name's files take one turn, whatever it sends: the other names' files go on.
#[tokio::test(start_paused = true)]
async fn one_name_cannot_take_all_turns_for_files() {
    let rig = Rig::new().await;
    let (greedy, good) = (rig.caller("vm-9", &["vm-1"]).await, rig.caller("lead", &["vm-1"]).await);
    let with = |files: Vec<String>| NewMessage { files, ..new(&["vm-1"], "see the file") };
    let mut messages = Vec::new();
    for n in 0..4 {
        messages.push(with(vec![rig.upload(&greedy, "a.txt", format!("slow {n}").as_bytes()).await]));
    }
    let mine = with(vec![rig.upload(&good, "a.txt", b"quick").await]);
    rig.cloud.trouble(Of::S3, "HEAD upload/vm-9", Trouble::Late(Duration::from_secs(9)), 1_000);
    let slow = async { tokio::join!(rig.send(&greedy, &messages[0]), rig.send(&greedy, &messages[1]), rig.send(&greedy, &messages[2]), rig.send(&greedy, &messages[3])) };
    let quick = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let asked = Instant::now();
        assert!(rig.send(&good, &mine).await.is_ok());
        // Less than one slow answer of S3: it waited for no file of the other one.
        assert!(asked.elapsed() < Duration::from_secs(9), "{:?}", asked.elapsed());
    };
    let (sent, ()) = tokio::join!(slow, quick);
    let mut sent = [sent.0, sent.1, sent.2, sent.3].map(|sent| sent.map(|_| ()).map_err(|refused| refused.code));
    sent.sort_by_key(Result::is_err);
    assert_eq!(sent, [Ok(()), Err(Code::Busy), Err(Code::Busy), Err(Code::Busy)], "its others hear that soon and can come again");
}

/// The message that begins a pause leaves its uploads for another one.
#[tokio::test(start_paused = true)]
async fn a_pause_takes_no_uploads() {
    let rig = Rig::new().await;
    let token = Verified { claims: Claims { per_hour: 2, ..claims("lead", &["vm-1"], NOW) }, kid: KEY.into() };
    let lead = rig.service.admit(token, Route::Present).await.expect("a good token");
    let upload = rig.upload(&lead, "a.txt", b"plain").await;
    for n in 1..=2 {
        assert_eq!(rig.send(&lead, &new(&["vm-1"], "x")).await, Ok(n));
    }
    let with = || NewMessage { files: vec![upload.clone()], ..new(&["vm-1"], "see the file") };
    assert_eq!(code(rig.send(&lead, &with()).await), Some(Code::Paused));
    assert_eq!(rig.log("paused").len(), 1);
    rig.pass(PAUSE_S + 1).await;
    assert_eq!(rig.send(&lead, &with()).await, Ok(3), "another message");
}

/// An upload belongs to the message that takes it, or the day's limit would count one upload for any number of copies.
#[tokio::test(start_paused = true)]
async fn an_upload_goes_with_one_message() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1"]).await;
    let (upload, never) = (rig.upload(&lead, "a.txt", b"plain").await, rig.announce(&lead, "b.txt", 5, &"0a".repeat(32)).await.expect("a place"));
    let with = |files: &[&String]| NewMessage { files: files.iter().map(|f| f.to_string()).collect(), ..new(&["vm-1"], "see the file") };
    // A refused message leaves it for the next one.
    assert_eq!(code(rig.send(&lead, &with(&[&upload, &never])).await), Some(Code::FileMissing));
    let first = with(&[&upload]);
    rig.cloud.trouble(Of::Table, "TransactWriteItems", Trouble::HangUp, 1_000);
    assert_eq!(code(rig.send(&lead, &first).await), Some(Code::StoreFault));
    rig.cloud.trouble_ends();
    assert_eq!(code(rig.send(&lead, &with(&[&upload])).await), Some(Code::FileMissing), "it is the first one's already");
    assert_eq!(rig.send(&lead, &first).await, Ok(1));
    assert_eq!(rig.cloud.objects("record/").iter().filter(|key| key.contains("/file-")).count(), 1);
    // Two at the same time: one of them has it.
    let upload = rig.upload(&lead, "a.txt", b"plain").await;
    let (one, two) = (with(&[&upload]), with(&[&upload]));
    let (one, two) = tokio::join!(rig.send(&lead, &one), rig.send(&lead, &two));
    let mut both = [one.map_err(|e| e.code), two.map_err(|e| e.code)];
    both.sort_by_key(Result::is_err);
    assert_eq!(both, [Ok(2), Err(Code::FileMissing)]);
}

/// Files that take long hold back other files, never a message without one. What takes too long is given up, and the same
/// message again goes on where it stopped.
#[tokio::test(start_paused = true)]
async fn slow_files_keep_no_other_message_waiting() {
    let rig = Rig::new().await;
    let lead = rig.caller("lead", &["vm-1"]).await;
    let text = "\u{1}".repeat(TEXT_MAX / 2);
    let mut sends = Vec::new();
    for n in 0..4 {
        let from = rig.caller(&format!("vm-{}", 2 + n), &["vm-1"]).await;
        let mut files = Vec::new();
        for k in 0..5 {
            files.push(rig.upload(&from, &format!("{n}-{k}"), format!("file {n} {k}").as_bytes()).await);
        }
        sends.push((from, NewMessage { files, ..new(&["vm-1"], &text) }));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    rig.cloud.trouble(Of::S3, "HEAD upload/", Trouble::Late(Duration::from_secs(9)), 1_000);
    rig.cloud.trouble(Of::S3, "COPY record/", Trouble::Late(Duration::from_secs(20)), 1_000);
    let plain = new(&["vm-1"], &text);
    let began = Instant::now();
    let send = |n: usize| rig.send(&sends[n].0, &sends[n].1);
    let all = async { tokio::join!(send(0), send(1), send(2), send(3)) };
    let others = async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let asked = Instant::now();
        assert_eq!(rig.send(&lead, &plain).await, Ok(1));
        assert_eq!(rig.send(&sends[0].0, &new(&["vm-1"], "one of those whose files are at work")).await, Ok(1));
        // Less than one slow answer of S3: neither waited for a file.
        assert!(asked.elapsed() < Duration::from_secs(9), "{:?}", asked.elapsed());
        assert_eq!(rig.service.0.file_work.available_permits(), 0);
    };
    let (sent, ()) = tokio::join!(all, others);
    // 5 files of 29 s each do not fit into 120 s.
    for sent in [sent.0, sent.1, sent.2, sent.3] {
        assert_eq!(code(sent), Some(Code::FileUnchecked));
    }
    assert!((SEND_LIMIT..SEND_LIMIT + Duration::from_secs(5)).contains(&began.elapsed()), "{:?}", began.elapsed());
    // A send that was given up copies what it began with.
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!((rig.service.0.room.free(), rig.service.0.file_work.available_permits()), (3 * 1_048_576, FILE_WORK));
    rig.cloud.trouble_ends();
    assert!(send(0).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_send_with_files_can_be_repeated_after_any_fault() {
    let rig = Rig::new().await;
    let (lead, vm) = (rig.caller("lead", &["vm-1"]).await, rig.caller("vm-1", &["lead"]).await);
    let mut ears = rig.listen(&vm).await;
    let s500 = Trouble::Status(500, "InternalError");
    let mut cases = Vec::new();
    for what in ["GetItem UPLOAD#", "UpdateItem UPLOAD#", "HEAD upload/", "COPY record/"] {
        for trouble in [s500.clone(), Trouble::HangUp, Trouble::Lost, Trouble::Cut, Trouble::Throttle] {
            cases.push((what, trouble));
        }
    }
    cases.push(("COPY record/", Trouble::Status(200, "InternalError")));
    let mut failed = 0;
    for (number, (what, trouble)) in (1..).zip(cases) {
        let case = format!("{what} {trouble:?}");
        let text = text_file(100_000, &case);
        let message = NewMessage { files: vec![rig.upload(&lead, "a.txt", &text).await], ..new(&["vm-1"], &case) };
        rig.cloud.trouble(if what.contains("Item") { Of::Table } else { Of::S3 }, what, trouble, 3);
        let mut sent = rig.send(&lead, &message).await;
        failed += u32::from(sent.is_err());
        for _ in 0..5 {
            if sent.is_ok() {
                break;
            }
            assert_eq!(code(sent), Some(Code::StoreFault), "{case}");
            tokio::time::sleep(Duration::from_secs(1)).await;
            sent = rig.send(&lead, &message).await;
        }
        assert_eq!(sent, Ok(number), "{case}");
        assert_eq!(ears.message().await, (number, false, case.clone()));
        let kept = rig.cloud.object(&format!("record/{}/file-1", record::message_id("lead", &message.id)));
        assert!(kept == Some(text), "{case}");
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    assert!(failed > 10, "the troubles hit: {failed}");
}
