use super::agent_tokens::agent_token_at;
use super::pasted::{Said, Taken};
use super::*;
use std::cell::Cell;
use std::collections::VecDeque;

const NOW: u64 = 1_800_000_000;

/// No piece of a token in `text`.
#[track_caller]
fn holds_no_token(text: &str, tokens: &[&str]) {
    for t in tokens {
        assert!(t.split('.').all(|part| !text.contains(&part[..24])), "a token in {} bytes of text", text.len());
    }
}

fn message(content: &str) -> String {
    serde_json::json!({"type": "user", "uuid": "00000001-0000-4000-8000-000000000001", "message": {"role": "user", "content": content}}).to_string()
}

fn content(line: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(line).expect("still JSON")["message"]["content"].as_str().expect("a text").to_string()
}

/// Every form a token is pasted in: bare, as a line of any quoting, several, one twice, broken by a terminal's line ends;
/// the text around it stays as it was and the line stays JSON.
#[test]
fn a_pasted_token_leaves_its_lines_name_in_the_message() {
    let (one, two) = (agent_token_at(&["app-logs"], "read", NOW + 60, 1), agent_token_at(&["shop-db", "shop-api"], "*", NOW + 60, 2));
    let take = |text: &str| {
        let taken = Taken::from_line(message(text).as_bytes()).expect("a token");
        let names: Vec<String> = taken.tokens.iter().map(|p| p.name.clone()).collect();
        let left = content(&taken.line(Said::Stored(&names)));
        for said in [Said::Stored(&names), Said::NotStored, Said::Hidden] {
            holds_no_token(&String::from_utf8(taken.line(said)).unwrap(), &[&one, &two]);
        }
        holds_no_token(&format!("{taken:?}"), &[&one, &two]);
        (left, taken.tokens.iter().map(|p| (p.name.clone(), p.place, p.token.expose().clone())).collect::<Vec<_>>())
    };
    let stored = |name: &str| format!("[agent token AI_ENV_JWT_{name}: stored in this project's .env]");
    let (left, tokens) = take(&format!("Here: {one}. Read \"the\" logs\nof today"));
    assert_eq!(left, format!("Here: {}. Read \"the\" logs\nof today", stored("APP_LOGS")));
    assert_eq!(tokens, [("APP_LOGS".to_string(), Place::Free, one.clone())]);
    for line in [format!("AI_ENV_JWT_ONE={one}"), format!("export AI_ENV_JWT_ONE=\"{one}\""), format!("AI_ENV_JWT_ONE = '{one}'")] {
        let (left, tokens) = take(&format!("add\n{line}\nand go"));
        assert_eq!((left, tokens), (format!("add\n{}\nand go", stored("ONE")), vec![("ONE".to_string(), Place::Named, one.clone())]), "{}", &line[..20]);
    }
    let (left, tokens) = take(&format!("AI_ENV_JWT_ONE={one}\nAI_ENV_JWT_TWO={two}\n{one}"));
    assert_eq!(left, format!("{}\n{}\n{}", stored("ONE"), stored("TWO"), stored("ONE")));
    assert_eq!(tokens.len(), 2, "each token once");
    assert_eq!(take(&format!("\"{two}\"")).0, format!("\"{}\"", stored("SHOP_DB_SHOP_API")), "a bare token's quotes stay");
    assert_eq!(take(&format!("TOKEN={one}")).0, format!("TOKEN={}", stored("APP_LOGS")), "another variable is no line of ours");
    let wrapped: String = one.as_bytes().chunks(80).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("\r\n  ");
    let (left, tokens) = take(&format!("AI_ENV_JWT_ONE={wrapped}\ngo"));
    assert_eq!((left, tokens[0].2.as_str()), (format!("{}\ngo", stored("ONE")), one.as_str()));
    assert_eq!(content(&Taken::from_line(message(&one).as_bytes()).unwrap().line(Said::NotStored)), "[agent token AI_ENV_JWT_APP_LOGS: taken out of this message and not in this project's .env yet]");
}

/// A line that holds no part of an agent token beyond a header's first characters, the same in all of them, is not touched:
/// another JWT, a long run of base64. The message keeps its other fields byte for byte.
#[test]
fn a_line_without_a_token_is_left_alone() {
    let one = agent_token_at(&["app-logs"], "read", NOW + 60, 1);
    for text in ["no token here", "eyJ", &one[..11], &one[..60], &one[1..], &format!("eyJ{}", crate::temp_values::random_alnum(16_000)), &format!("{}x{}", &one[..32], &one[32..])] {
        assert_eq!(Taken::from_line(message(text).as_bytes()), None, "{} bytes", text.len());
    }
    let line = format!(r#"{{"type":"user" , "message":{{"role":"user","content":[{{"type":"text","text":"{one}"}}]}},"uuid":"u\u0031","n":1.50}}"#);
    let left = Taken::from_line(line.as_bytes()).unwrap().line(Said::Hidden);
    assert_eq!(String::from_utf8(left).unwrap(), line.replace(&one, "[agent token]"));
}

const NOT_WHOLE: &str = "[agent token: taken out of this message, it was not whole]";

/// A token that is not whole comes out with all of its parts, and nobody stores it: cut short, its end replaced by the words
/// behind it, quoted as a mail quotes, one character lost. The words around it and a whole token behind it stay what they are.
#[test]
fn a_token_that_is_not_whole_is_taken_out() {
    let (one, two) = (agent_token_at(&["app-logs"], "read", NOW + 60, 1), agent_token_at(&["shop-api"], "*", NOW + 60, 2));
    let take = |text: &str| {
        let taken = Taken::from_line(message(text).as_bytes()).expect("a token");
        assert!(taken.left_out().is_some_and(|n| n.contains("not a whole one") && !n.contains("more than")));
        let left = taken.line(Said::NotStored);
        holds_no_token(&String::from_utf8(left.clone()).unwrap(), &[&one, &two]);
        (content(&left), taken.tokens.iter().map(|p| (p.name.clone(), p.token.expose().clone())).collect::<Vec<_>>())
    };
    let none = Vec::new;
    let cut = &one[..one.len() - 30];
    for text in [cut, &one[..400], &one[..one.len() - 1]] {
        assert_eq!(take(text), (NOT_WHOLE.to_string(), none()), "{} characters", text.len());
        assert_eq!(take(&format!("export AI_ENV_JWT_ONE=\"{text}\" please\nread the logs of the whole day")), (format!("{NOT_WHOLE} please\nread the logs of the whole day"), none()), "{} characters", text.len());
    }
    let words = "please read the logs of the whole day and then those of the night before";
    assert!(words.replace(' ', "").len() > one.len() - cut.len());
    assert_eq!(take(&format!("{cut} {words}")), (format!("{NOT_WHOLE} {words}"), none()));
    // Forty lines, the last about as long as the others.
    let width = one.len().div_ceil(40);
    let quoted: String = one.as_bytes().chunks(width).map(|c| format!("> {}\n", String::from_utf8_lossy(c))).collect();
    let (left, tokens) = take(&format!("see\n{quoted}thanks"));
    assert_eq!((left, tokens), (format!("see\n> {NOT_WHOLE}\nthanks"), none()));
    let framed: String = one.as_bytes().chunks(width).map(|c| format!("\u{2502} {} \u{2502}\r\n", String::from_utf8_lossy(c))).collect();
    assert!(take(&framed).1.is_empty());
    let (a, b) = one.split_at(3_000);
    assert_eq!(take(&format!("{a}\u{2026}{b}")), (NOT_WHOLE.to_string(), none()));
    // The whole token behind it is a token of its own.
    let two_stays = "[agent token AI_ENV_JWT_TWO: taken out of this message and not in this project's .env yet]";
    assert_eq!(take(&format!("AI_ENV_JWT_ONE={cut}\nAI_ENV_JWT_TWO={two}")), (format!("{NOT_WHOLE}\n{two_stays}"), vec![("TWO".to_string(), two.clone())]));
    assert_eq!(take(&format!("{cut}\n{two}")).1, [("SHOP_API".to_string(), two.clone())]);
    assert_eq!(take(&format!("{two}\n{cut}")).1, [("SHOP_API".to_string(), two.clone())]);
}

/// A terminal's line ends at any width leave a token whole, also a last part of a few characters with a full stop behind it.
#[test]
fn a_token_wrapped_at_any_width_is_whole() {
    let one = agent_token_at(&["app-logs"], "read", NOW + 60, 1);
    let lacking = |n: usize| (one.len() - n) / 40;
    for width in [64, 76, 80, 129, 500, lacking(3), lacking(15), one.len() - 5, one.len() - 1] {
        let wrapped: Vec<String> = one.as_bytes().chunks(width).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
        for text in [format!("{}. Then go on", wrapped.join("\n")), format!("{}\ngo", wrapped.join("\r\n  "))] {
            let taken = Taken::from_line(message(&text).as_bytes()).expect("a token");
            assert_eq!((taken.tokens.len(), taken.left_out()), (1, None), "width {width}, a last part of {}", one.len() % width);
            assert!(taken.tokens[0].token.expose() == &one, "width {width}");
        }
    }
}

/// Every token of a message comes out, and the first [`TOKENS_MAX`] are stored; the owner hears of the others.
#[test]
fn more_tokens_than_a_file_holds_all_come_out() {
    let tokens: Vec<String> = (0..=TOKENS_MAX).map(|i| agent_token_at(&["app-logs"], "read", NOW + 60 + i as u64, 1)).collect();
    let taken = Taken::from_line(message(&tokens.join("\n")).as_bytes()).expect("tokens");
    assert_eq!(taken.tokens.len(), TOKENS_MAX);
    let left = taken.line(Said::NotStored);
    holds_no_token(&String::from_utf8(left.clone()).unwrap(), &tokens.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(content(&left).ends_with(&format!("\n[agent token: taken out of this message, which held more than {TOKENS_MAX}]")));
    assert!(taken.left_out().is_some_and(|n| n.contains(&format!("stores the first {TOKENS_MAX}"))));
}

/// A bare token's name: its scope's sources, each once; `ALL` for a glob; never longer than a name may be.
#[test]
fn a_bare_tokens_name_comes_from_its_scope() {
    let name = |sources: &[&str]| name_from_scope(&agent_token_at(sources, "read", NOW + 60, 1));
    assert_eq!((name(&["app-logs"]), name(&["app-logs", "shop.db", "app-logs"]), name(&["*"])), ("APP_LOGS".to_string(), "APP_LOGS_SHOP_DB".to_string(), "ALL".to_string()));
    let long = name(&["a-very-long-source-name-1", "a-very-long-source-name-2", "a-very-long-source-name-3"]);
    assert!(valid_name(&long) && long.len() <= agent_env::NAME_MAX, "{long}");
}

/// What a VM's `.env` answers next, and what it was asked.
#[derive(Default)]
pub(crate) struct FakeVm {
    id: String,
    pub(crate) lines: RefCell<Vec<EnvToken>>,
    pub(crate) sets: RefCell<Vec<Vec<(String, Place)>>>,
    pub(crate) refuse: RefCell<VecDeque<EnvFault>>,
    pub(crate) reads: Cell<u32>,
    /// The next read answers what the lines were when it was asked, once this fires.
    slow: RefCell<Option<tokio::sync::oneshot::Receiver<()>>>,
    /// Its image is older than the command.
    old: Cell<bool>,
}

impl FakeVm {
    /// The next read waits for the sender.
    fn slow_read(&self) -> tokio::sync::oneshot::Sender<()> {
        let (go, wait) = tokio::sync::oneshot::channel();
        *self.slow.borrow_mut() = Some(wait);
        go
    }

    /// Its lines' names and ends, in name order.
    fn held(&self) -> Vec<(String, u64)> {
        let mut held: Vec<(String, u64)> = self.lines.borrow().iter().map(|l| (l.name.clone(), l.exp)).collect();
        held.sort();
        held
    }
}

/// The line `p` goes to among `lines` (`ai_env_relay_client::envfile::placed`).
fn place(lines: &mut Vec<EnvToken>, p: &Put) -> String {
    let taken = |name: &str| lines.iter().any(|l| l.name == name);
    let name = match p.place {
        Place::Free => match lines.iter().find(|l| l.token == p.token) {
            Some(l) => l.name.clone(),
            None => std::iter::once(p.name.clone()).chain((2..).map(|n| format!("{}_{n}", p.name))).find(|n| !taken(n)).unwrap(),
        },
        Place::Named => p.name.clone(),
    };
    lines.retain(|l| l.name != name);
    lines.push(EnvToken { name: name.clone(), token: p.token.clone(), exp: peek(p.token.expose()).unwrap().exp });
    name
}

impl EnvChannel for Rc<FakeVm> {
    fn vm(&self) -> &str {
        &self.id
    }

    fn read(&self) -> EnvFuture<Vec<EnvToken>> {
        self.reads.set(self.reads.get() + 1);
        let answer = if self.old.get() { Err(EnvFault::OldImage) } else { Ok(self.lines.borrow().clone()) };
        let slow = self.slow.borrow_mut().take();
        Box::pin(async move {
            if let Some(go) = slow {
                let _ = go.await;
            }
            answer
        })
    }

    fn set(&self, puts: Vec<Put>) -> EnvFuture<Vec<String>> {
        self.sets.borrow_mut().push(puts.iter().map(|p| (p.name.clone(), p.place)).collect());
        let answer = match self.refuse.borrow_mut().pop_front() {
            Some(e) => Err(e),
            None => Ok(puts.iter().map(|p| place(&mut self.lines.borrow_mut(), p)).collect()),
        };
        Box::pin(async move { answer })
    }
}

pub(crate) fn vm(id: &str) -> Rc<FakeVm> {
    Rc::new(FakeVm { id: id.into(), ..FakeVm::default() })
}

pub(crate) fn line_of(name: &str, exp: u64, fill: u8) -> EnvToken {
    EnvToken { name: name.into(), token: Secret::new(agent_token_at(&["app-logs"], "read", exp, fill)), exp }
}

/// The tokens a VM held at the last turn's end go into the next VM, the unexpired ones alone and once; the same VM started
/// again gets none; a token whose line the owner removed is not brought back.
#[tokio::test]
async fn unexpired_tokens_follow_a_chat_to_its_next_vm() {
    let (one, two) = (vm("vm-1"), vm("vm-2"));
    let keeper = TokenKeeper::default();
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await, None);
    *one.lines.borrow_mut() = vec![line_of("LONG", NOW + 600, 1), line_of("SHORT", NOW + 60, 2), line_of("REMOVED", NOW + 600, 3)];
    assert_eq!(keeper.after_turn(NOW).await, None);
    one.lines.borrow_mut().pop();
    assert_eq!(keeper.after_turn(NOW + 1).await, None);
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW + 2).await, None);
    assert!(one.sets.borrow().is_empty(), "its own VM holds them");
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW + 60).await, None);
    assert_eq!(*two.sets.borrow(), [vec![("LONG".to_string(), Place::Free)]]);
    assert_eq!(keeper.after_turn(NOW + 61).await, None);
    assert_eq!((two.sets.borrow().len(), two.reads.get()), (1, 1));
    holds_no_token(&format!("{keeper:?}"), &[one.lines.borrow()[0].token.expose()]);
    // A reopened chat's wrapper held nothing: what it read from the VM it leaves goes along.
    let (reopened, three) = (TokenKeeper::default(), vm("vm-3"));
    reopened.bring(vec![line_of("LONG", NOW + 600, 1), line_of("SHORT", NOW + 60, 2)]);
    assert_eq!(reopened.arrive(Rc::new(Rc::clone(&three)), true, NOW + 60).await, None);
    assert_eq!(*three.sets.borrow(), [vec![("LONG".to_string(), Place::Free)]]);
}

fn named_put(name: &str, exp: u64, fill: u8) -> Put {
    Put { name: name.into(), token: line_of(name, exp, fill).token, place: Place::Named }
}

fn held(list: &[(&str, u64)]) -> Vec<(String, u64)> {
    list.iter().map(|(name, exp)| ((*name).to_string(), *exp)).collect()
}

/// What came into a VM's `.env` after the last turn's end goes along: read as the chat leaves, or by a reading under way as it
/// moved. A VM that does not answer then costs nothing that was held, and neither does a second move before any turn.
#[tokio::test]
async fn what_a_vm_got_late_goes_along() {
    let (one, two, three, four) = (vm("vm-1"), vm("vm-2"), vm("vm-3"), vm("vm-4"));
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    one.lines.borrow_mut().push(line_of("ONE", NOW + 600, 1));
    keeper.after_turn(NOW).await;
    one.lines.borrow_mut().push(line_of("LATE", NOW + 700, 2));
    keeper.leaving().await;
    keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW).await;
    assert_eq!(two.held(), held(&[("LATE", NOW + 700), ("ONE", NOW + 600)]));

    two.old.set(true);
    keeper.leaving().await;
    keeper.arrive(Rc::new(Rc::clone(&three)), true, NOW).await;
    assert_eq!(three.held(), two.held(), "no turn ended in the second one, and it did not answer");

    three.lines.borrow_mut().push(line_of("LATER", NOW + 800, 3));
    let go = three.slow_read();
    let moved = async {
        assert_eq!(keeper.arrive(Rc::new(Rc::clone(&four)), true, NOW).await, None);
        assert_eq!(four.held(), two.held());
        go.send(()).unwrap();
    };
    let (said, ()) = tokio::join!(keeper.after_turn(NOW), moved);
    assert_eq!(four.held(), held(&[("LATE", NOW + 700), ("LATER", NOW + 800), ("ONE", NOW + 600)]));
    assert_eq!(*four.sets.borrow().last().unwrap(), [("LATER".to_string(), Place::Free)], "the late one alone");
    assert!(said.is_some_and(|s| s.contains("1 agent token that waited")));

    // Nothing late: the new VM is not written again, and the owner reads nothing.
    let (five, go) = (vm("vm-5"), four.slow_read());
    let moved = async {
        keeper.arrive(Rc::new(Rc::clone(&five)), true, NOW).await;
        go.send(()).unwrap();
    };
    assert_eq!((tokio::join!(keeper.after_turn(NOW), moved).0, five.sets.borrow().len(), five.held()), (None, 1, four.held()));
}

/// A token that a message brings while the lines are read is not lost by that reading, at a turn's end or as the chat leaves.
#[tokio::test]
async fn a_token_stored_during_a_reading_is_held() {
    let (one, two) = (vm("vm-1"), vm("vm-2"));
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    let store = async |name: &str, fill: u8, go: tokio::sync::oneshot::Sender<()>| {
        keeper.store(vec![named_put(name, NOW + 600, fill)]).await.expect("stored");
        go.send(()).unwrap();
        // The VM goes before another reading of it is through.
        one.old.set(true);
    };
    let go = one.slow_read();
    tokio::join!(keeper.after_turn(NOW), store("ONE", 1, go));
    assert_eq!(one.reads.get(), 2, "once more");
    one.old.set(false);
    keeper.inner.borrow_mut().reads = true;
    let go = one.slow_read();
    tokio::join!(keeper.leaving(), store("TWO", 2, go));
    keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW).await;
    assert_eq!(two.held(), held(&[("ONE", NOW + 600), ("TWO", NOW + 600)]));
}

/// The last token the owner gave a line is the one that ends up on it: one that waited is dropped once a later one is
/// stored, of two that wait the later one stays, and what a chat brings along comes behind both.
#[tokio::test]
async fn the_owners_last_token_for_a_line_stays_on_it() {
    let (one, two) = (vm("vm-1"), vm("vm-2"));
    let keeper = TokenKeeper::default();
    let fails = |vm: &FakeVm| vm.refuse.borrow_mut().push_back(EnvFault::Failed("no answer".into()));
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    fails(&one);
    keeper.store(vec![named_put("ONE", NOW + 100, 1)]).await.unwrap_err();
    keeper.store(vec![named_put("ONE", NOW + 200, 2)]).await.expect("stored");
    assert_eq!((keeper.after_turn(NOW).await, one.held()), (None, held(&[("ONE", NOW + 200)])));

    for (exp, fill) in [(NOW + 300, 3), (NOW + 400, 4), (NOW + 300, 3)] {
        fails(&one);
        keeper.store(vec![named_put("ONE", exp, fill)]).await.unwrap_err();
    }
    fails(&one);
    keeper.store(vec![Put { place: Place::Free, ..named_put("ONE", NOW + 500, 5) }]).await.unwrap_err();
    keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW).await;
    assert_eq!(two.held(), held(&[("ONE", NOW + 300), ("ONE_2", NOW + 500)]), "the one it replaces does not come along");
}

/// The agent may write the reasons a VM answers with: the owner hears a few of them, not one after each turn.
#[tokio::test]
async fn a_chat_is_told_a_few_reasons() {
    let one = vm("vm-1");
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    one.refuse.borrow_mut().extend((0..20).map(|n| EnvFault::Failed(format!("reason {n}"))));
    keeper.store(vec![named_put("ONE", NOW + 600, 1)]).await.unwrap_err();
    let mut told = 0;
    for _ in 1..20 {
        told += usize::from(keeper.after_turn(NOW).await.is_some());
    }
    assert_eq!(told, TOLD_MAX - 1, "the first was the message's own");
}

/// A new VM that refuses the tokens costs the chat one line, not its start: each turn's end tries again, says a reason once,
/// and says when they are in.
#[tokio::test]
async fn a_failed_carry_is_told_once_and_tried_again() {
    let (one, two) = (vm("vm-1"), vm("vm-2"));
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    *one.lines.borrow_mut() = vec![line_of("ONE", NOW + 600, 1)];
    keeper.after_turn(NOW).await;
    let refused = EnvFault::Refused { code: "not_ignored".into(), message: "git does not ignore .env".into() };
    two.refuse.borrow_mut().extend([refused.clone(), refused.clone(), refused]);
    let said = keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW).await.expect("a line");
    assert!(said.contains("1 agent token") && said.contains("git does not ignore .env"), "{said}");
    assert_eq!((keeper.after_turn(NOW).await, keeper.after_turn(NOW).await), (None, None), "said once");
    assert!(keeper.after_turn(NOW).await.is_some_and(|s| s.contains("that waited is in the .env")), "it got in");
    assert_eq!((keeper.after_turn(NOW).await, two.sets.borrow().len()), (None, 4));
}

/// A pasted token goes to the chat's VM at once; one no VM took waits, and is written before the claude of the next one
/// starts. An expired one is dropped.
#[tokio::test]
async fn a_pasted_token_no_vm_took_waits_for_the_next() {
    let one = vm("vm-1");
    let keeper = TokenKeeper::default();
    assert!(keeper.store(vec![named_put("ONE", NOW + 600, 1)]).await.is_err(), "no VM yet");
    assert!(keeper.store(vec![named_put("TWO", NOW + 5, 2)]).await.is_err());
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW + 5).await, None);
    assert_eq!(*one.sets.borrow(), [vec![("ONE".to_string(), Place::Named)]]);
    assert_eq!(keeper.store(vec![named_put("ONE", NOW + 700, 3)]).await, Ok(vec!["ONE".to_string()]));
    let two = vm("vm-2");
    keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW + 5).await;
    assert_eq!(two.lines.borrow()[0].exp, NOW + 700, "a stored token is carried without a turn in between");
}

/// A chat without relay tools reads nothing at its turns' ends until a token is pasted into it; an image older than the
/// command is asked no second time.
#[tokio::test]
async fn a_chat_without_relay_tools_is_not_read() {
    let one = vm("vm-1");
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), false, NOW).await;
    keeper.after_turn(NOW).await;
    assert_eq!(one.reads.get(), 0);
    let put = Put { name: "ONE".into(), token: line_of("ONE", NOW + 600, 1).token, place: Place::Named };
    keeper.store(vec![put]).await.expect("stored");
    keeper.after_turn(NOW).await;
    assert_eq!(one.reads.get(), 1);
    one.old.set(true);
    keeper.after_turn(NOW).await;
    keeper.after_turn(NOW).await;
    assert_eq!(one.reads.get(), 2);
}

/// The command's answers as the VM may write them: only whole tokens under good names count, a refusal's text is cut to a
/// note's size and cleaned, and anything else is a failure.
#[test]
fn what_the_vm_answers_is_checked() {
    let token = agent_token_at(&["app-logs"], "read", NOW + 60, 1);
    let line = |name: &str, token: &str| Line { name: name.into(), token: Secret::new(token.into()) };
    let good = checked(vec![line("ONE", &token), line("ONE", &token), line("two", &token), line("CUT", &token[..500])]);
    assert_eq!(good.iter().map(|t| (t.name.as_str(), t.exp)).collect::<Vec<_>>(), [("ONE", NOW + 60)]);
    let refused = serde_json::from_str::<Reply>(&serde_json::json!({"refused": {"code": "symlink", "message": format!("a\u{1b}[2J\n\u{202e}b\u{200b}{token}{}", "x".repeat(900))}}).to_string()).unwrap();
    let EnvFault::Refused { code, message } = unexpected(refused) else { panic!("a refusal") };
    assert!(code == "symlink" && message.chars().count() <= 300 && !message.chars().any(char::is_control) && message.starts_with("a [2J b"), "{message:?}");
    holds_no_token(&message, &[&token]);
    let set = |names: &[&str], count: usize| named(Reply::Set { names: names.iter().map(|n| (*n).to_string()).collect() }, count);
    assert_eq!(set(&["ONE", "TWO"], 2), Ok(vec!["ONE".to_string(), "TWO".to_string()]));
    for (names, count) in [(&["ONE"][..], 2), (&["ONE", "TWO"], 1), (&["one"], 1), (&["A=B"], 1), (&["A\nB"], 1)] {
        assert!(matches!(set(names, count), Err(EnvFault::Failed(_))), "{names:?} for {count}");
    }
    let request = serde_json::to_value(SetRequest { tokens: &[Put { name: "ONE".into(), token: Secret::new("t".into()), place: Place::Free }], names: &["TWO".to_string()] }).unwrap();
    assert_eq!(request, serde_json::json!({"tokens": [{"name": "ONE", "token": "t", "place": "free"}], "names": ["TWO"]}), "what the command reads");
}

/// One command through the real shim, in this process: it runs in the chat's directory with the request on its stdin alone;
/// its answer comes back; an exit of the argument parser is an old image, any other a failure with its first line; and no file
/// of the Mac's or the VM's home holds the token.
// `test` is said for `make lint`, which takes a listener outside the shim and the panel in a test alone.
#[cfg(all(test, feature = "shim"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_gets_its_request_on_stdin_through_the_real_shim() {
    use crate::bridge::agent::{AgentTarget, RunPolicy};
    use crate::bridge::api::{FakeMicrovmApi, IdleSpec, RunSpec, FAKE_IMAGE_ARN};
    use crate::bridge::config::{Paths, TransportCfg};
    use crate::bridge::transport::AgentDial;
    use crate::shim::health::{ProbeSpec, ShimOpts, ShimState};
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;

    async fn serve(router: axum::Router) -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, router.into_make_service_with_connect_info::<crate::shim::peer::Peer>()).await.unwrap() });
        addr
    }
    let home = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(home.path()).unwrap();
    // SAFETY: getuid/getgid cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let shim = std::sync::Arc::new(ShimState::with("/nonexistent/claude".into(), ShimOpts { home: dir.clone(), uid, gid, ..ShimOpts::default() }, ProbeSpec::default(), std::sync::Arc::new(crate::shim::sys::RealSys)));
    shim.set_bound();
    let (hooks, app) = (serve(crate::shim::hooks::router(shim.clone())).await, serve(crate::shim::health::router(shim.clone())).await);
    let api = FakeMicrovmApi::new();
    let spec = RunSpec {
        image_arn: FAKE_IMAGE_ARN.into(),
        image_version: "1.0".into(),
        execution_role_arn: None,
        ingress_connectors: vec![],
        egress_connectors: vec![],
        idle: IdleSpec { max_idle_s: 300, suspended_s: 900, auto_resume: true },
        max_duration_s: 900,
        run_hook_payload: "{}".into(),
        client_token: uuid::Uuid::now_v7().to_string(),
    };
    let vm = api.run(&spec).await.unwrap();
    api.advance_all();
    let session = crate::temp_values::temp_secret("env-session");
    let payload = crate::wire::frame::RunHookPayload::new(&Secret::new(session.clone()), "owner@mac", "2026-10-07T08:00:00Z").to_json().unwrap();
    let body = serde_json::json!({ "microvmId": vm.id, "runHookPayload": payload }).to_string();
    let answered = tokio::task::spawn_blocking(move || {
        let mut s = std::net::TcpStream::connect(hooks).unwrap();
        s.set_read_timeout(Some(crate::bridge::MUST_HAPPEN)).unwrap();
        s.write_all(format!("POST /aws/lambda-microvms/runtime/v1/run HTTP/1.1\r\nHost: {hooks}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    });
    assert!(answered.await.unwrap().starts_with("HTTP/1.1 200"));
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::from_root_and_env(root.path().join("bridge"), None);
    let env = AgentEnv {
        api: &api,
        ep: &api,
        paths: &paths,
        target: AgentTarget { vm_id: vm.id.clone(), endpoint: vm.endpoint.clone(), session_token: Secret::new(session), vpc: false, shell: false },
        policy: RunPolicy::from_cfg(&TransportCfg::default(), &VmRow::default(), None),
        dial: AgentDial { local: Some(app) },
    };
    // What it was given goes back in its answer: its arguments and directory as the names, a digest of its stdin as the third.
    let program = dir.join("relay-mcp");
    std::fs::write(&program, "#!/bin/sh\n[ \"$2\" = old ] && exit 2\n[ \"$2\" = bad ] && { echo 'broken here' >&2; exit 3; }\nprintf '{\"set\":{\"names\":[\"%s\",\"%s\",\"%s\"]}}\\n' \"$*\" \"$(pwd -P)\" \"$(shasum -a 256 | cut -c1-64)\"\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Its first start, without a limit: macOS looks at a new file then, for seconds on a busy Mac.
    let first = std::process::Command::new(&program).args(["--env-file", "old"]).status().unwrap();
    assert_eq!(first.code(), Some(2));
    let project = dir.join("project");
    std::fs::create_dir(&project).unwrap();
    let token = agent_token_at(&["app-logs"], "read", NOW + 60, 1);
    // Longer than one frame: every token a file may hold.
    let puts: Vec<Put> = (0..TOKENS_MAX).map(|i| Put { name: format!("N{i}"), token: Secret::new(token.clone()), place: Place::Free }).collect();
    let request = Secret::new(serde_json::to_vec(&SetRequest { tokens: &puts, names: &[] }).unwrap());
    assert!(request.expose().len() > 2 * crate::wire::frame::CHUNK_MAX);
    let ask = |op: &'static str| run(&env, BTreeMap::new(), project.to_str().unwrap(), program.to_str().unwrap(), op, &request);
    let Reply::Set { names } = ask("set").await.unwrap() else { panic!("the program's answer") };
    let digest: String = <sha2::Sha256 as sha2::Digest>::digest(request.expose()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(names, ["--env-file set".to_string(), project.display().to_string(), digest]);
    assert_eq!(ask("old").await.err(), Some(EnvFault::OldImage));
    assert_eq!(ask("bad").await.err(), Some(EnvFault::Failed("the command for the .env ended with 3: broken here".into())));
    let mut todo = vec![root.path().to_path_buf(), dir];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => todo.push(e.path()),
                Ok(t) if t.is_file() => holds_no_token(&String::from_utf8_lossy(&std::fs::read(e.path()).unwrap_or_default()), &[&token]),
                _ => {}
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(6), shim.spawns.shutdown("test")).await;
}
