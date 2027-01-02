use super::agent_tokens::{agent_token_at, messenger_token};
use super::pasted::{Said, Taken};
use super::*;
use std::cell::Cell;
use std::collections::VecDeque;

const NOW: u64 = 1_800_000_000;

thread_local! {
    /// The program a test runs in the place of [`PROGRAM`], on the thread that starts it.
    pub(super) static OWN_PROGRAM: RefCell<Option<String>> = const { RefCell::new(None) };
}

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

/// The tokens of a message on the lines `names`.
fn tokens_on(names: &[String]) -> Stored {
    Stored { tokens: Ok(names.to_vec()), credentials: Ok(Vec::new()) }
}

/// Every form a token is pasted in: bare, as a line of any quoting, several, one twice, broken by a terminal's line ends;
/// the text around it stays as it was and the line stays JSON.
#[test]
fn a_pasted_token_leaves_its_lines_name_in_the_message() {
    let (one, two) = (agent_token_at(&["app-logs"], "read", NOW + 60, 1), agent_token_at(&["shop-db", "shop-api"], "*", NOW + 60, 2));
    let take = |text: &str| {
        let taken = Taken::from_line(message(text).as_bytes()).expect("a token");
        let names: Vec<String> = taken.puts.tokens.iter().map(|p| p.name.clone()).collect();
        let stored = tokens_on(&names);
        let left = content(&taken.line(Said::Stored(&stored)));
        for said in [Said::Stored(&stored), Said::NotStored, Said::Hidden] {
            holds_no_token(&String::from_utf8(taken.line(said)).unwrap(), &[&one, &two]);
        }
        holds_no_token(&format!("{taken:?}"), &[&one, &two]);
        (left, taken.puts.tokens.iter().map(|p| (p.name.clone(), p.place, p.token.expose().clone())).collect::<Vec<_>>())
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
        (content(&left), taken.puts.tokens.iter().map(|p| (p.name.clone(), p.token.expose().clone())).collect::<Vec<_>>())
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
            assert_eq!((taken.puts.tokens.len(), taken.left_out()), (1, None), "width {width}, a last part of {}", one.len() % width);
            assert!(taken.puts.tokens[0].token.expose() == &one, "width {width}");
        }
    }
}

/// Every token of a message comes out, and the first [`TOKENS_MAX`] are stored; the owner hears of the others.
#[test]
fn more_tokens_than_a_file_holds_all_come_out() {
    let tokens: Vec<String> = (0..=TOKENS_MAX).map(|i| agent_token_at(&["app-logs"], "read", NOW + 60 + i as u64, 1)).collect();
    let taken = Taken::from_line(message(&tokens.join("\n")).as_bytes()).expect("tokens");
    assert_eq!(taken.puts.tokens.len(), TOKENS_MAX);
    let left = taken.line(Said::NotStored);
    holds_no_token(&String::from_utf8(left.clone()).unwrap(), &tokens.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(content(&left).ends_with(&format!("\n[agent token: taken out of this message, which held more than {TOKENS_MAX}]")));
    assert!(taken.left_out().is_some_and(|n| n.contains(&format!("stores the first {TOKENS_MAX}"))));
}

/// A messenger token comes out of any line, whole or not, and nobody stores it: the owner reads whose it is and what ends it.
/// The words and the agent tokens around it are what they would be without it.
#[test]
fn a_messenger_token_is_taken_out_and_stored_nowhere() {
    const GONE: &str = "[messenger token: taken out of this message and stored nowhere]";
    let (lead, other, agents) = (messenger_token("lead", 1), messenger_token("vm-1", 2), agent_token_at(&["app-logs"], "read", NOW + 60, 3));
    let take = |text: &str| {
        let taken = Taken::from_line(message(text).as_bytes()).expect("a token");
        for said in [Said::NotStored, Said::Hidden] {
            holds_no_token(&String::from_utf8(taken.line(said)).unwrap(), &[&lead, &other, &agents]);
        }
        let note = taken.left_out().expect("a note");
        holds_no_token(&format!("{note} {taken:?}"), &[&lead, &other, &agents]);
        assert!(!note.contains("agent token out"), "{note}");
        let tokens: Vec<(String, String)> = taken.puts.tokens.iter().map(|p| (p.name.clone(), p.token.expose().clone())).collect();
        assert!(taken.puts.credentials.is_empty());
        (content(&taken.line(Said::NotStored)), tokens, note)
    };
    let (left, tokens, note) = take(&format!("Use {lead}. Then \"go\" on"));
    assert_eq!((left, tokens), (format!("Use {GONE}. Then \"go\" on"), Vec::new()));
    assert!(note.contains("(of lead)") && note.contains("ai-env messenger revoke lead, then ai-env messenger release lead and ai-env messenger tokens --only lead "), "{note}");
    // As a terminal copies it, and in parts of which one is missing: nobody can say whose it was.
    for width in [64, 80, 129, lead.len() - 5] {
        let wrapped: Vec<String> = lead.as_bytes().chunks(width).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
        assert_eq!(take(&format!("{}\nand go", wrapped.join("\r\n  "))).0, format!("{GONE}\nand go"), "width {width}");
    }
    for cut in [&lead[..lead.len() - 30], &lead[..400]] {
        let (left, _, note) = take(&format!("{cut} please"));
        assert!(left == format!("{GONE} please") && note.contains("ai-env messenger revoke NAME") && !note.contains("(of"), "{note}");
    }
    // Beside an agent token in either order, each is what it is; one twice is named once.
    let stays = "[agent token AI_ENV_JWT_LOGS: taken out of this message and not in this project's .env yet]";
    for (text, left) in [
        (format!("{lead}\nAI_ENV_JWT_LOGS={agents}\n{other} {lead}"), format!("{GONE}\n{stays}\n{GONE} {GONE}")),
        (format!("AI_ENV_JWT_LOGS={agents}\n{lead}\n{other}"), format!("{stays}\n{GONE}\n{GONE}")),
    ] {
        let (got, tokens, note) = take(&text);
        assert_eq!((got, tokens), (left, vec![("LOGS".to_string(), agents.clone())]));
        assert!(note.contains("(of lead, vm-1)") && note.contains("revoke NAME"), "{note}");
    }
    // Under the name of an agent token's line it is no agent token either.
    assert_eq!(take(&format!("export AI_ENV_JWT_LOGS=\"{lead}\" x")).0, format!("{GONE} x"));
    // A request for the chat's title.
    let request = serde_json::json!({"type": "control_request", "request_id": "r1", "request": {"subtype": "generate_session_title", "description": format!("Use {lead}")}}).to_string();
    let hidden = Taken::from_line(request.as_bytes()).expect("a token").line(Said::Hidden);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&hidden).unwrap()["request"]["description"], "Use [messenger token]");
}

/// The header is the same in all of a key's tokens: the claims with the signature are as good as the whole token. A messenger
/// token comes out without its beginning too, and through frames and margins, and the owner hears that a piece may be left.
#[test]
fn a_messenger_token_that_lost_its_beginning_is_taken_out() {
    let one = messenger_token("lead", 1);
    let claims = one.find('.').unwrap() + 1;
    let lines = |before: &str, width: usize, after: &str| one.as_bytes().chunks(width).map(|c| format!("{before}{}{after}\n", String::from_utf8_lossy(c))).collect::<String>();
    for (what, text) in [
        ("its first character lost", one[1..].to_string()),
        ("three lost", one[3..].to_string()),
        ("half of the header lost", one[60..].to_string()),
        ("one in the middle of the header lost", format!("{}{}", &one[..30], &one[31..])),
        ("claims and signature", one[claims..].to_string()),
        ("the same without a piece of the end", one[claims..one.len() - 100].to_string()),
        ("claims that a line end cuts at once", format!("{}\n{}", &one[claims - 20..claims + 5], &one[claims + 5..])),
        ("a line end behind the first character", format!("{}\n{}", &one[..1], &one[1..])),
        ("a line end behind the second", format!("{}\n{}", &one[..2], &one[2..])),
        ("a frame that is padded", lines("\u{2502} ", 76, &format!("{}\u{2502}", " ".repeat(120)))),
        ("a margin", lines(&" ".repeat(30), 80, "")),
        ("a margin with a bar, and no beginning", lines(&format!("{}| ", " ".repeat(40)), 100, "")[60..].to_string()),
        ("a mail's marks", lines("> ", 76, "")),
        ("blanks around the dots", one.replace('.', " . ")),
        ("line ends around the dots, no beginning", one[1..].replace('.', "\r\n.\r\n")),
    ] {
        let taken = Taken::from_line(message(&format!("Take this:\n{text}\nand write to the other agent")).as_bytes()).unwrap_or_else(|| panic!("{what}: nothing taken"));
        let left = content(&taken.line(Said::NotStored));
        // A piece of the header alone is none of the secret.
        let longest = left.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_').filter(|piece| one[claims..].contains(piece)).map(str::len).max().unwrap();
        assert!(longest < 16, "{what}: a piece of {longest} characters is left");
        assert!(left.starts_with("Take this:\n") && left.ends_with("\nand write to the other agent") && taken.puts.is_empty(), "{what}");
        // With blanks around its dots the header is a piece of its own.
        assert_eq!(left.matches("[messenger token: ").count(), if what.starts_with("blanks") { 2 } else { 1 }, "{what}");
        let note = taken.left_out().unwrap();
        // What has blanks alone between its pieces is whole.
        assert_eq!(note.contains("a piece of it may still stand in the message: end it now"), !note.contains("(of lead)"), "{what}: {note}");
        assert!(note.contains("ai-env messenger revoke"), "{what}: {note}");
    }
    // The words behind it stay, a long one too.
    let word = "https://example.com/a/page-with-a-name-that-is-longer-than-forty-characters";
    let left = content(&Taken::from_line(message(&format!("{}\nThen look at the page there: {word}", &one[1..])).as_bytes()).unwrap().line(Said::NotStored));
    assert!(left.ends_with(&format!("]\nThen look at the page there: {word}")), "{left}");
    // Another JSON object in the same letters stays, wherever a line of it ends.
    let other = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, r#"{"page":"https://example.com/messenger"}"#);
    for text in [other.clone(), format!("{}\n{}", &other[..5], &other[5..])] {
        assert!(Taken::from_line(message(&text).as_bytes()).is_none(), "{text}");
    }
}

/// A value of `words` random words.
fn words(words: usize) -> String {
    crate::temp_values::random_words::<8>()[..words].join(" ")
}

fn credential_put(name: &str, value: &str) -> PutCredential {
    PutCredential { name: name.into(), value: Secret::new(value.into()), place: Place::Named }
}

/// What `line` holds, each credential on its line and each token stored under its name; and its text, once all of it is stored.
#[track_caller]
fn stored_from(line: &str) -> (String, Puts) {
    let taken = Taken::from_line(line.as_bytes()).expect("something to take");
    let stored = Stored { tokens: Ok(taken.puts.tokens.iter().map(|p| p.name.clone()).collect()), credentials: Ok(taken.puts.credentials.iter().map(|p| p.name.clone()).collect()) };
    (String::from_utf8(taken.line(Said::Stored(&stored))).unwrap(), taken.puts)
}

/// Credentials come out of a message beside agent tokens, in the order they stand there, and the line stays JSON with its
/// other bytes. Of a variable set twice the last value counts; a value with a quote and a backslash is what JSON says it is.
#[test]
fn pasted_credentials_leave_their_names_in_the_message() {
    let (one, [a, b, c]) = (agent_token_at(&["app-logs"], "read", NOW + 60, 1), [words(2), words(3), words(1)]);
    let odd = format!("{c}\"\\{c}\\");
    let text = format!("Use\nAI_DOCKER_GIT_A=\"{a}\"\nAI_ENV_JWT_ONE={one}\r\nexport AI_DOCKER_REGISTRY_B='{b}' {one}\nAI_DOCKER_SECRET_C=\"{odd}\"\nAI_DOCKER_GIT_A=\"{c} {c}\"\nso \"that\" works");
    let (left, puts) = stored_from(&message(&text));
    let token = "[agent token AI_ENV_JWT_ONE: stored in this project's .env]";
    let stored = |name: &str| format!("[credential {name}: stored in this project's .env]");
    let (git, registry, secret) = (stored("AI_DOCKER_GIT_A"), stored("AI_DOCKER_REGISTRY_B"), stored("AI_DOCKER_SECRET_C"));
    assert_eq!(content(left.as_bytes()), format!("Use\n{git}\n{token}\r\n{registry} {token}\n{secret}\n{git}\nso \"that\" works"));
    assert_eq!(puts.credentials, [credential_put("AI_DOCKER_GIT_A", &format!("{c} {c}")), credential_put("AI_DOCKER_REGISTRY_B", &b), credential_put("AI_DOCKER_SECRET_C", &odd)]);
    assert_eq!(puts.tokens.len(), 1);
    // Whatever became of them, no value stays, in the text or in Debug.
    let taken = Taken::from_line(message(&text).as_bytes()).unwrap();
    let mixed = Stored { tokens: Ok(vec!["ONE".into()]), credentials: Err(EnvFault::NoCredentials) };
    for said in [Said::Stored(&mixed), Said::NotStored, Said::Hidden] {
        let left = content(&taken.line(said));
        assert!([&a, &b, &c].iter().all(|v| !left.contains(v.as_str())), "{said:?}: {left}");
    }
    assert!(!format!("{taken:?} {:?}", taken.puts).contains(&c), "Debug holds no value");
    assert_eq!(content(&taken.line(Said::Stored(&mixed))).matches("[credential AI_DOCKER_GIT_A: taken out of this message and not in this project's .env yet]").count(), 2);
    // The rest of the line, an odd JSON of the host's, keeps its bytes.
    let line = format!(r#"{{"type":"user" , "message":{{"role":"user","content":[{{"type":"text","text":"\u00e9 AI_DOCKER_GIT_A=\u0022{a}\" \/ok"}}]}},"uuid":"u\u0031","n":1.50}}"#);
    assert_eq!(stored_from(&line).0, line.replace(&format!("AI_DOCKER_GIT_A=\\u0022{a}\\\""), &git));
    // A token as a value is stored as the token it is.
    let (left, puts) = stored_from(&message(&format!("AI_DOCKER_SECRET_A=\"{one}\"")));
    assert_eq!((content(left.as_bytes()), puts.tokens.len(), puts.credentials.len()), ("AI_DOCKER_SECRET_A=\"[agent token AI_ENV_JWT_APP_LOGS: stored in this project's .env]\"".to_string(), 1, 0));
}

/// A credential no line can hold comes out and the owner hears why, by its name; more of them than a file holds all come out.
#[test]
fn a_credential_that_cannot_be_stored_is_taken_out_and_told() {
    let (a, b) = (words(1), words(1));
    let taken = Taken::from_line(message(&format!("AI_DOCKER_SECRET_KEY=\"{a}\n{b}\" and AI_DOCKER_GIT_A=\"{a} {b}\ngo")).as_bytes()).unwrap();
    assert!(taken.puts.is_empty());
    let of = |name: &str| format!("[credential {name}: taken out of this message, its value cannot be stored]");
    assert_eq!(content(&taken.line(Said::NotStored)), format!("{} and {}\ngo", of("AI_DOCKER_SECRET_KEY"), of("AI_DOCKER_GIT_A")));
    let told = taken.left_out().expect("a note");
    assert!(told.contains("AI_DOCKER_SECRET_KEY (its value holds a line end") && told.contains("AI_DOCKER_GIT_A (its value has no closing quote)") && !told.contains(&a), "{told}");
    let lines: String = (0..=CREDENTIALS_MAX).map(|i| format!("AI_DOCKER_SECRET_N{i}=\"{a}{i}\"\n")).collect();
    let taken = Taken::from_line(message(&lines).as_bytes()).unwrap();
    assert_eq!((taken.puts.credentials.len(), content(&taken.line(Said::Hidden))), (CREDENTIALS_MAX, "[credential]\n".repeat(CREDENTIALS_MAX + 1)));
    assert!(taken.left_out().is_some_and(|n| n.contains(&format!("AI_DOCKER_SECRET_N{CREDENTIALS_MAX} (a .env holds at most {CREDENTIALS_MAX})"))));
}

/// The box of a permission's refusal holds the owner's words twice: the note names a credential once for each reason.
#[test]
fn a_credential_refused_twice_is_named_once() {
    let text = format!("AI_DOCKER_SECRET_A=\"{}\n\" AI_DOCKER_SECRET_A=\"{}", words(1), words(1));
    let line = serde_json::json!({"type": "control_response", "response": {"subtype": "success", "request_id": "c1", "response": {"behavior": "deny", "message": text, "typedFeedback": text}}}).to_string();
    let told = Taken::from_line(line.as_bytes()).unwrap().left_out().expect("a note");
    let once = |what: &str| told.matches(what).count() == 1;
    assert!(once("AI_DOCKER_SECRET_A (its value holds a line end") && once("AI_DOCKER_SECRET_A (its value has no closing quote)"), "{told}");
}

/// The title is asked with the message's text, maybe cut in a value: nothing of it stays. Of an answer to the CLI only what the
/// owner wrote is looked at: the text of a file the agent is about to write goes back as it came.
#[test]
fn a_request_and_an_answer_hold_no_credential_of_the_owners() {
    use crate::temp_values::{pem_block, random_bytes, KEY_LABEL};
    let [a, b] = [words(1), words(2)];
    let request = |text: &str| serde_json::json!({"type": "control_request", "request_id": "t1", "request": {"subtype": "generate_session_title", "description": text, "persist": false}}).to_string();
    let hidden = |text: &str| {
        let left = Taken::from_line(request(text).as_bytes()).expect("a credential").line(Said::Hidden);
        serde_json::from_slice::<serde_json::Value>(&left).unwrap()["request"]["description"].as_str().unwrap().to_string()
    };
    assert_eq!(hidden(&format!("use AI_DOCKER_GIT_A=\"{b}\" now")), "use [credential] now");
    for cut in [format!("\"{a}\n{b}\n{a}"), format!("\"{a} \"{b}\n{a}"), format!("{{\n  \"user\": \"\",\n  \"word\": \"{a}"), pem_block(KEY_LABEL, &random_bytes(96))[..120].to_string()] {
        assert_eq!(hidden(&format!("use AI_DOCKER_SECRET_KEY={cut}")), "use [credential]", "{} bytes", cut.len());
    }

    let answer = |response: serde_json::Value| serde_json::json!({"type": "control_response", "response": {"subtype": "success", "request_id": "c1", "response": response}}).to_string();
    let text = format!("AI_DOCKER_GIT_A=\"{b}\"");
    let agents = serde_json::json!({"behavior": "allow", "updatedInput": {"file_path": "/w/README.md", "content": text}, "toolUseID": "x"});
    assert_eq!(Taken::from_line(answer(agents).as_bytes()), None);
    for owners in [
        serde_json::json!({"behavior": "deny", "message": text}),
        serde_json::json!({"behavior": "allow", "updatedInput": {"questions": [{"question": "AI_DOCKER_GIT_A=x?"}], "answers": {"AI_DOCKER_GIT_A=x?": text}}}),
        serde_json::json!({"behavior": "allow", "updatedInput": {"questions": [], "answers": {}, "annotations": {"which": {"notes": text}}}}),
        // As the extension writes the words of a permission's box and the comments on a plan: twice each.
        serde_json::json!({"behavior": "deny", "message": text, "typedFeedback": text}),
        serde_json::json!({"behavior": "allow", "updatedInput": {"plan": "1. Build it", "userFeedback": text, "userComments": [{"id": "1", "selectedText": "Build", "comment": text}]}}),
    ] {
        let line = answer(owners);
        let written = serde_json::to_string(&text).unwrap();
        let (left, puts) = stored_from(&line);
        assert_eq!((left, puts.credentials), (line.replace(&written, "\"[credential AI_DOCKER_GIT_A: stored in this project's .env]\""), vec![credential_put("AI_DOCKER_GIT_A", &b)]));
    }
}

/// Values with any characters in them, in the ways an owner writes an assignment; a fixed seed, so always the same ones. No
/// part of a value stays in the message or is in the note. What is stored is the value, or, without quotes, all of the line
/// from it on; and the words around it stay, or go to the line's end when nothing is stored.
#[test]
fn random_credentials_leave_nothing_behind() {
    let mut state = 20_261_227_u64;
    let mut below = |n: usize| {
        // SplitMix64.
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    };
    // The quote or backtick right around the assignment, and what stands around both.
    let forms = [
        (None, "", ""), (None, "see\n- ", "\nand \"so\" on"), (None, "```sh\n", "\r\n```\nit's here"), (None, "it says FOO=1\\n", "\\nBAR=2"), (None, "env = {", "}"), (None, "run -e", " image"),
        (Some('`'), "set ", ", please"), (Some('"'), "run -e ", " image \"x\""), (Some('\''), "echo ", " >> .env"), (Some('"'), "[", ",\"MODE=x\"]"),
    ];
    let key = crate::temp_values::KEY_LABEL;
    for case in 0..4_000 {
        let mut chars = |from: std::ops::RangeInclusive<u8>, n: usize| (0..n).map(|_| char::from(from.start() + u8::try_from(below(from.len())).unwrap())).collect::<String>();
        let (word, any) = (chars(b'a'..=b'z', 12), chars(b'!'..=b'~', 20));
        let (value, secrets) = match below(8) {
            0 => (format!(r#"{{"username": "", "word": "{word}"}}"#), vec![word]),
            1 => (format!("{{\n  \"username\": \"\",\n  \"word\": \"{word}\"{}\n}}", ["", ","][below(2)]), vec![word]),
            2 => (format!("-----BEGIN {key}-----\n{word}\n-----END {key}-----\n").repeat(1 + below(2)).trim_end().to_string(), vec![word]),
            3 | 4 => (format!("{word}{}{}", ["\"", "'", "`", "\\", "=", " ", " \"", "'s "][below(8)], &any[..8]), vec![word, any[..8].to_string()]),
            _ => (any.clone(), vec![any]),
        };
        let (wrap, before, after) = forms[below(forms.len())];
        let quote = [None, Some('"'), Some('\'')][below(3)].filter(|q| wrap != Some(*q));
        let [quoted, wrapped] = [quote, wrap].map(|q| q.map(String::from).unwrap_or_default());
        let text = format!("{before}{wrapped}AI_DOCKER_SECRET_A={quoted}{value}{quoted}{wrapped}{after}");
        let what = format!("case {case}: {text:?}");
        let taken = Taken::from_line(message(&text).as_bytes()).unwrap_or_else(|| panic!("nothing taken, {what}"));
        let left = content(&taken.line(Said::Hidden));
        let shown = format!("{left}\n{}", taken.left_out().unwrap_or_default());
        assert!(secrets.iter().all(|s| !shown.contains(&s[..6]) && !shown.contains(&s[s.len() - 6..])), "{left:?} of {what}");
        let whole = format!("{before}{wrapped}[credential]{wrapped}{after}");
        let lines_end = format!("{before}{wrapped}[credential]{}", after.find(['\r', '\n']).map_or("", |at| &after[at..]));
        match taken.puts.credentials.as_slice() {
            [one] => assert!(*one.value.expose() == value && left == whole || quote.is_none() && one.value.expose().starts_with(&value) && left == lines_end, "{left:?} of {what}"),
            _ => assert!(taken.left_out().is_some() && (left == whole || left == lines_end), "{left:?} of {what}"),
        }
    }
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
    pub(crate) credentials: RefCell<Vec<Credential>>,
    pub(crate) sets: RefCell<Vec<Vec<(String, Place)>>>,
    pub(crate) refuse: RefCell<VecDeque<EnvFault>>,
    pub(crate) reads: Cell<u32>,
    /// The next command answers what it found when it was asked, once this fires.
    slow: RefCell<Option<tokio::sync::oneshot::Receiver<()>>>,
    /// Its image is older than the command.
    old: Cell<bool>,
    /// Its image is older than credentials.
    tokens_only: Cell<bool>,
}

impl FakeVm {
    /// The next command's answer waits for the sender.
    fn slow(&self) -> tokio::sync::oneshot::Sender<()> {
        let (go, wait) = tokio::sync::oneshot::channel();
        *self.slow.borrow_mut() = Some(wait);
        go
    }

    fn answer<T: 'static>(&self, answer: Result<T, EnvFault>) -> EnvFuture<T> {
        let slow = self.slow.borrow_mut().take();
        Box::pin(async move {
            if let Some(go) = slow {
                let _ = go.await;
            }
            answer
        })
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

    fn read(&self) -> EnvFuture<EnvLines> {
        self.reads.set(self.reads.get() + 1);
        let answer = if self.old.get() { Err(EnvFault::OldImage) } else { Ok(EnvLines { tokens: self.lines.borrow().clone(), credentials: self.credentials.borrow().clone() }) };
        self.answer(answer)
    }

    fn set(&self, puts: Puts) -> EnvFuture<Vec<String>> {
        assert!(puts.tokens.is_empty() != puts.credentials.is_empty(), "one kind at a time, so an older image takes the tokens still");
        self.sets.borrow_mut().push(puts.tokens.iter().map(|p| (p.name.clone(), p.place)).chain(puts.credentials.iter().map(|p| (p.name.clone(), p.place))).collect());
        let answer = match self.refuse.borrow_mut().pop_front() {
            Some(e) => Err(e),
            None if self.tokens_only.get() && !puts.credentials.is_empty() => Err(EnvFault::NoCredentials),
            None => {
                let credentials = puts.credentials.iter().map(|p| {
                    let mut there = self.credentials.borrow_mut();
                    if p.place == Place::Named || !there.iter().any(|c| c.name == p.name) {
                        there.retain(|c| c.name != p.name);
                        there.push(Credential { name: p.name.clone(), value: p.value.clone() });
                    }
                    p.name.clone()
                });
                Ok(puts.tokens.iter().map(|p| place(&mut self.lines.borrow_mut(), p)).chain(credentials).collect())
            }
        };
        self.answer(answer)
    }
}

pub(crate) fn vm(id: &str) -> Rc<FakeVm> {
    Rc::new(FakeVm { id: id.into(), ..FakeVm::default() })
}

/// [`TokenKeeper::store`] for tokens alone.
async fn store(keeper: &TokenKeeper, tokens: Vec<Put>) -> Result<Vec<String>, EnvFault> {
    keeper.store(Puts { tokens, credentials: Vec::new() }).await.tokens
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
    reopened.bring(EnvLines { tokens: vec![line_of("LONG", NOW + 600, 1), line_of("SHORT", NOW + 60, 2)], credentials: Vec::new() });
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
    let go = three.slow();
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
    let (five, go) = (vm("vm-5"), four.slow());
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
        store(&keeper, vec![named_put(name, NOW + 600, fill)]).await.expect("stored");
        go.send(()).unwrap();
        // The VM goes before another reading of it is through.
        one.old.set(true);
    };
    let go = one.slow();
    tokio::join!(keeper.after_turn(NOW), store("ONE", 1, go));
    assert_eq!(one.reads.get(), 2, "once more");
    one.old.set(false);
    keeper.inner.borrow_mut().reads = true;
    let go = one.slow();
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
    store(&keeper, vec![named_put("ONE", NOW + 100, 1)]).await.unwrap_err();
    store(&keeper, vec![named_put("ONE", NOW + 200, 2)]).await.expect("stored");
    assert_eq!((keeper.after_turn(NOW).await, one.held()), (None, held(&[("ONE", NOW + 200)])));

    for (exp, fill) in [(NOW + 300, 3), (NOW + 400, 4), (NOW + 300, 3)] {
        fails(&one);
        store(&keeper, vec![named_put("ONE", exp, fill)]).await.unwrap_err();
    }
    fails(&one);
    store(&keeper, vec![Put { place: Place::Free, ..named_put("ONE", NOW + 500, 5) }]).await.unwrap_err();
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
    store(&keeper, vec![named_put("ONE", NOW + 600, 1)]).await.unwrap_err();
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
    assert!(keeper.after_turn(NOW).await.is_some_and(|s| s.contains("that waited has its line in the .env")), "it got in");
    assert_eq!((keeper.after_turn(NOW).await, two.sets.borrow().len()), (None, 4));
}

/// A pasted token goes to the chat's VM at once; one no VM took waits, and is written before the claude of the next one
/// starts. An expired one is dropped.
#[tokio::test]
async fn a_pasted_token_no_vm_took_waits_for_the_next() {
    let one = vm("vm-1");
    let keeper = TokenKeeper::default();
    assert!(store(&keeper, vec![named_put("ONE", NOW + 600, 1)]).await.is_err(), "no VM yet");
    assert!(store(&keeper, vec![named_put("TWO", NOW + 5, 2)]).await.is_err());
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW + 5).await, None);
    assert_eq!(*one.sets.borrow(), [vec![("ONE".to_string(), Place::Named)]]);
    assert_eq!(store(&keeper, vec![named_put("ONE", NOW + 700, 3)]).await, Ok(vec!["ONE".to_string()]));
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
    store(&keeper, vec![put]).await.expect("stored");
    keeper.after_turn(NOW).await;
    assert_eq!(one.reads.get(), 1);
    one.old.set(true);
    keeper.after_turn(NOW).await;
    keeper.after_turn(NOW).await;
    assert_eq!(one.reads.get(), 2);
}

/// Credentials follow a chat to its next VM as the tokens do, but have no end. One whose line is there already leaves it; one of
/// a message, stored or waiting, replaces it and what an earlier VM held.
#[tokio::test]
async fn credentials_follow_a_chat_to_its_next_vm() {
    let (one, two, three) = (vm("vm-1"), vm("vm-2"), vm("vm-3"));
    let [a, b, c, d] = [words(2), words(2), words(2), words(2)];
    let (of, give) = (credential_line, credential_puts);
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    *one.lines.borrow_mut() = vec![line_of("ONE", NOW + 60, 1)];
    *one.credentials.borrow_mut() = vec![of("AI_DOCKER_GIT_A", &a), of("AI_DOCKER_GIT_B", &b)];
    keeper.after_turn(NOW).await;
    assert_eq!(keeper.store(give("AI_DOCKER_GIT_B", &c)).await.credentials, Ok(vec!["AI_DOCKER_GIT_B".to_string()]));
    *two.credentials.borrow_mut() = vec![of("AI_DOCKER_GIT_A", &d)];
    // The token has ended by then.
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW + 60).await, None);
    assert_eq!(*two.sets.borrow(), [vec![("AI_DOCKER_GIT_A".to_string(), Place::Free), ("AI_DOCKER_GIT_B".to_string(), Place::Free)]]);
    assert_eq!(*two.credentials.borrow(), [of("AI_DOCKER_GIT_A", &d), of("AI_DOCKER_GIT_B", &c)]);
    keeper.after_turn(NOW).await;
    // One that waits for a VM is the owner's last word on its line: the one held there does not come along.
    two.refuse.borrow_mut().push_back(EnvFault::Failed("no answer".into()));
    assert_eq!(keeper.store(give("AI_DOCKER_GIT_A", &a)).await.credentials, Err(EnvFault::Failed("no answer".into())));
    assert!(!format!("{keeper:?}").contains(&a));
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&three)), true, NOW).await, None);
    assert_eq!(*three.credentials.borrow(), [of("AI_DOCKER_GIT_A", &a), of("AI_DOCKER_GIT_B", &c)]);
    // A reopened chat's wrapper held nothing: what it read from the VM it leaves goes along.
    let (reopened, four) = (TokenKeeper::default(), vm("vm-4"));
    reopened.bring(EnvLines { tokens: Vec::new(), credentials: vec![of("AI_DOCKER_GIT_A", &a)] });
    assert_eq!(reopened.arrive(Rc::new(Rc::clone(&four)), true, NOW).await, None);
    assert_eq!(*four.credentials.borrow(), [of("AI_DOCKER_GIT_A", &a)]);
}

fn credential_line(name: &str, value: &str) -> Credential {
    Credential { name: name.into(), value: Secret::new(value.into()) }
}

/// A message's one credential.
fn credential_puts(name: &str, value: &str) -> Puts {
    Puts { tokens: Vec::new(), credentials: vec![credential_put(name, value)] }
}

/// As with the tokens, no credential is lost on a chat's way: one that came into a VM after the last turn's end, one that a
/// reading under way finds after the move, and one a message brought into the VM the chat was leaving. A VM's own line, which
/// stayed as another one was brought along, goes along from there on, though that VM answers no more.
#[tokio::test]
async fn what_a_vm_got_late_of_credentials_goes_along() {
    let vms: Vec<Rc<FakeVm>> = (1..=7).map(|n| vm(&format!("vm-{n}"))).collect();
    let keeper = TokenKeeper::default();
    let to = async |n: usize| keeper.arrive(Rc::new(Rc::clone(&vms[n])), true, NOW).await;
    let names = |n: usize| vms[n].credentials.borrow().iter().map(|c| c.name.clone()).collect::<Vec<_>>();
    to(0).await;
    keeper.after_turn(NOW).await;
    vms[0].credentials.borrow_mut().push(credential_line("AI_DOCKER_GIT_A", &words(2)));
    keeper.leaving().await;
    to(1).await;
    assert_eq!(names(1), ["AI_DOCKER_GIT_A"], "read as the chat left");

    vms[1].credentials.borrow_mut().push(credential_line("AI_DOCKER_GIT_B", &words(2)));
    let go = vms[1].slow();
    let moved = async {
        to(2).await;
        go.send(()).unwrap();
    };
    tokio::join!(keeper.after_turn(NOW), moved);
    assert_eq!(names(2), ["AI_DOCKER_GIT_A", "AI_DOCKER_GIT_B"], "read after the move");

    let go = vms[2].slow();
    let moved = async {
        to(3).await;
        go.send(()).unwrap();
    };
    let (stored, ()) = tokio::join!(keeper.store(credential_puts("AI_DOCKER_GIT_C", &words(2))), moved);
    assert!(stored.credentials.is_ok());
    keeper.after_turn(NOW).await;
    assert_eq!(names(3), ["AI_DOCKER_GIT_A", "AI_DOCKER_GIT_B", "AI_DOCKER_GIT_C"], "stored in the VM the chat left");

    // Two VMs that have their own line for one of them, which is brought along as the chat arrives, or at a turn's end.
    let own = [4, 5].map(|n| {
        let line = credential_line("AI_DOCKER_GIT_A", &words(2));
        vms[n].credentials.borrow_mut().push(line.clone());
        line
    });
    let holds = |line: &Credential| keeper.inner.borrow().held.credentials.contains(line);
    assert_eq!((to(4).await, holds(&own[0])), (None, true));
    vms[5].refuse.borrow_mut().push_back(EnvFault::Failed("no answer".into()));
    assert!(to(5).await.is_some() && keeper.after_turn(NOW).await.is_some() && holds(&own[1]));
    vms[5].old.set(true);
    keeper.leaving().await;
    to(6).await;
    assert_eq!((names(6).len(), vms[6].credentials.borrow().contains(&own[1])), (3, true), "the VM before answers no more");
}

/// The last value the owner gave a line is the one that ends up on it: one that waited is dropped once a later one is stored,
/// or once `ai-env session env` set another, which the owner hears; of two that wait the later one stays.
#[tokio::test]
async fn the_owners_last_credential_for_a_line_stays_on_it() {
    const GIT: &str = "AI_DOCKER_GIT_A";
    let (one, two, [a, b, c, d]) = (vm("vm-1"), vm("vm-2"), [words(2), words(2), words(2), words(2)]);
    let keeper = TokenKeeper::default();
    let paste = async |value: &str, fails: bool| {
        one.refuse.borrow_mut().extend(fails.then(|| EnvFault::Failed("no answer".into())));
        assert_eq!(keeper.store(credential_puts(GIT, value)).await.credentials.is_err(), fails);
    };
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    paste(&a, true).await;
    paste(&b, false).await;
    assert_eq!((keeper.after_turn(NOW).await, one.credentials.take()), (None, vec![credential_line(GIT, &b)]));

    paste(&a, true).await;
    paste(&c, true).await;
    assert_eq!(keeper.after_turn(NOW).await.as_deref(), Some("this chat's 1 credential that waited has its line in the .env in its VM now."));
    assert_eq!(*one.credentials.borrow(), [credential_line(GIT, &c)]);

    paste(&a, true).await;
    *one.credentials.borrow_mut() = vec![credential_line(GIT, &d)];
    // While the lines cannot be read, nothing is written over them.
    let sets = one.sets.borrow().len();
    one.old.set(true);
    assert!(keeper.after_turn(NOW).await.is_some_and(|said| said.contains("1 credential still did not get into the .env")));
    one.old.set(false);
    let said = keeper.after_turn(NOW).await.expect("a line");
    assert!(said.contains("has another value for AI_DOCKER_GIT_A") && !said.contains(&a) && !said.contains(&d), "{said}");
    assert_eq!((keeper.after_turn(NOW).await, one.sets.borrow().len()), (None, sets));

    // The same as the chat leaves: its next link says it.
    keeper.inner.borrow_mut().reads = true;
    paste(&a, true).await;
    *one.credentials.borrow_mut() = vec![credential_line(GIT, &b)];
    keeper.leaving().await;
    keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW).await;
    assert_eq!((keeper.take_lines(), two.credentials.take()), (vec![said], vec![credential_line(GIT, &b)]));
}

/// The retry of a credential that waits does not go out beside the store of a newer one for its line, though the turn's end
/// read the lines before it.
#[tokio::test]
async fn a_retry_beside_a_newer_credential_is_not_sent() {
    const GIT: &str = "AI_DOCKER_GIT_A";
    let (one, [a, b]) = (vm("vm-1"), [words(2), words(2)]);
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    keeper.after_turn(NOW).await;
    one.refuse.borrow_mut().push_back(EnvFault::Failed("no answer".into()));
    keeper.store(credential_puts(GIT, &a)).await;
    // The claude starts anew there: the reading that begins with it ends before the store of the next message does.
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await, None);
    let read = one.slow();
    let newer = async {
        let stored = one.slow();
        let ends = async {
            read.send(()).unwrap();
            // Time for a retry.
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            stored.send(()).unwrap();
        };
        tokio::join!(keeper.store(credential_puts(GIT, &b)), ends).0
    };
    assert!(tokio::join!(keeper.after_turn(NOW), newer).1.credentials.is_ok());
    keeper.after_turn(NOW).await;
    assert!(*one.credentials.borrow() == [credential_line(GIT, &b)], "the newer one");
}

/// Which value is the later one where the lines held here do not show it: one stored in the VM the chat was leaving is later
/// than the one that came along; claude's new start in the same VM writes nothing over a line that `ai-env session env` set
/// while one waited; and what a VM's first reading finds may be older than a message's.
#[tokio::test]
async fn a_credential_that_waits_gives_way_to_a_later_one_alone() {
    const GIT: &str = "AI_DOCKER_GIT_A";
    let (one, two, three, [a, b, c]) = (vm("vm-1"), vm("vm-2"), vm("vm-3"), [words(2), words(2), words(2)]);
    let fails = |vm: &FakeVm| vm.refuse.borrow_mut().push_back(EnvFault::Failed("no answer".into()));
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    *one.credentials.borrow_mut() = vec![credential_line(GIT, &a)];
    keeper.after_turn(NOW).await;
    let go = one.slow();
    let moved = async {
        keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW).await;
        go.send(()).unwrap();
    };
    assert!(tokio::join!(keeper.store(credential_puts(GIT, &b)), moved).0.credentials.is_ok());
    keeper.after_turn(NOW).await;
    assert!(*two.credentials.borrow() == [credential_line(GIT, &b)], "the message's, not the one that came along");

    fails(&two);
    keeper.store(credential_puts(GIT, &a)).await;
    *two.credentials.borrow_mut() = vec![credential_line(GIT, &c)];
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW).await, None);
    assert!(keeper.after_turn(NOW).await.is_some_and(|said| said.contains("has another value for AI_DOCKER_GIT_A")));
    assert!(*two.credentials.borrow() == [credential_line(GIT, &c)], "set while the other one waited");

    let reopened = TokenKeeper::default();
    *three.credentials.borrow_mut() = vec![credential_line(GIT, &a)];
    reopened.arrive(Rc::new(Rc::clone(&three)), true, NOW).await;
    fails(&three);
    reopened.store(credential_puts(GIT, &b)).await;
    reopened.after_turn(NOW).await;
    assert!(*three.credentials.borrow() == [credential_line(GIT, &b)], "the line was there before the message");
}

/// A token that waits goes out at a turn's end also when the lines cannot be read; a credential waits for them.
#[tokio::test]
async fn a_waiting_token_needs_no_reading() {
    let one = vm("vm-1");
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    one.refuse.borrow_mut().extend([EnvFault::Failed("no answer".into()), EnvFault::Failed("no answer".into())]);
    keeper.store(Puts { tokens: vec![named_put("ONE", NOW + 600, 1)], ..credential_puts("AI_DOCKER_GIT_A", &words(2)) }).await;
    one.old.set(true);
    let said = keeper.after_turn(NOW).await.expect("a line");
    assert!(said.contains("1 agent token that waited has its line in") && said.contains("1 credential still did not get into"), "{said}");
    assert_eq!((one.held(), one.credentials.borrow().len()), (held(&[("ONE", NOW + 600)]), 0));
}

/// A VM whose image is older than credentials takes a message's tokens still; its credentials wait, the owner hears it once,
/// and the next VM gets them. One reason for both kinds is one line.
#[tokio::test]
async fn an_older_vm_takes_the_tokens_and_the_credentials_wait() {
    let (one, two, value) = (vm("vm-1"), vm("vm-2"), words(2));
    let keeper = TokenKeeper::default();
    keeper.arrive(Rc::new(Rc::clone(&one)), true, NOW).await;
    let puts = Puts { tokens: vec![named_put("ONE", NOW + 600, 1)], credentials: vec![credential_put("AI_DOCKER_GIT_A", &value)] };
    one.tokens_only.set(true);
    let stored = keeper.store(puts).await;
    assert_eq!((stored.tokens, stored.credentials), (Ok(vec!["ONE".to_string()]), Err(EnvFault::NoCredentials)));
    assert_eq!((keeper.after_turn(NOW).await, one.held()), (None, held(&[("ONE", NOW + 600)])), "the message's note said it");
    assert_eq!(keeper.arrive(Rc::new(Rc::clone(&two)), true, NOW).await, None);
    assert_eq!((two.held(), two.credentials.borrow().len()), (held(&[("ONE", NOW + 600)]), 1));

    let three = vm("vm-3");
    three.tokens_only.set(true);
    let said = keeper.arrive(Rc::new(Rc::clone(&three)), true, NOW).await.expect("a line");
    assert_eq!(said, "this chat's 1 credential did not get into the .env of its new VM (the VM's image is older than credentials for Docker work). ai-env tries again after each turn.");
    let four = vm("vm-4");
    four.refuse.borrow_mut().extend([EnvFault::Failed("no answer".into()), EnvFault::Failed("no answer".into())]);
    let said = keeper.arrive(Rc::new(Rc::clone(&four)), true, NOW).await.expect("a line");
    assert_eq!(said, "this chat's 1 agent token and 1 credential did not get into the .env of its new VM (no answer). ai-env tries again after each turn.");
    assert_eq!(keeper.after_turn(NOW).await.as_deref(), Some("this chat's 1 agent token and 1 credential that waited have their lines in the .env in its VM now."));
}

/// Both sides mean the same JSON: what the Mac writes the VM's command does, and the Mac reads its answers. A request without
/// credentials is the one an image from before them reads; such an image's refusal of one with credentials, as of any field it
/// does not know, says that it is older.
#[test]
fn the_command_in_the_vm_reads_what_the_mac_writes() {
    use ai_env_relay_client::envfile::{answer, Op};
    use ai_env_relay_client::tokens::Project;
    let dir = tempfile::tempdir().unwrap();
    let git = std::process::Command::new("git").args(["init", "-q"]).current_dir(dir.path()).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_SYSTEM", "/dev/null").status().unwrap();
    assert!(git.success());
    std::fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
    let ask = |op: Op, request: &[u8]| {
        let reply = answer(op, &Project::around(dir.path()), &mut std::io::Cursor::new(request.to_vec()), NOW);
        serde_json::from_slice::<Reply>(&serde_json::to_vec(&reply).unwrap()).expect("an answer the Mac reads")
    };
    let read = || match ask(Op::Read, b"") {
        Reply::Held { lines, credentials } => EnvLines { tokens: checked(lines), credentials: checked_credentials(credentials) },
        _ => panic!("the lines"),
    };
    assert_eq!(read(), EnvLines::default(), "no file");
    let tokens = [named_put("ONE", NOW + 60, 1)];
    let odd = format!("{}\"\\'\u{e9}$", words(1));
    let credentials = [credential_put("AI_DOCKER_GIT_A", &words(2)), PutCredential { place: Place::Free, ..credential_put("AI_DOCKER_SECRET_B", &odd) }];
    let req = SetRequest { tokens: &tokens, names: &["TWO".to_string()], credentials: &credentials };
    let hidden = |json: &str| {
        let shown = scrub(json);
        assert!(json.contains(credentials[0].value.expose()) && !shown.contains(credentials[0].value.expose()) && !shown.contains(&odd[..8]), "{shown}");
    };
    hidden(&serde_json::to_string(&req).unwrap());
    let names = named(ask(Op::Set, &serde_json::to_vec(&req).unwrap()), &req).unwrap();
    assert_eq!(names, ["ONE", "AI_DOCKER_GIT_A", "AI_DOCKER_SECRET_B"]);
    hidden(&serde_json::to_string(&answer(Op::Read, &Project::around(dir.path()), &mut std::io::empty(), NOW)).unwrap());
    let held = read();
    assert_eq!((held.tokens.len(), held.credentials), (1, credentials.iter().map(|c| credential_line(&c.name, c.value.expose())).collect::<Vec<_>>()));
    // Its refusal of a credential is no word about its age.
    let bad = SetRequest { credentials: &[credential_put("AI_DOCKER_GIT_a", "x")], ..SetRequest::default() };
    assert!(matches!(older(named(ask(Op::Set, &serde_json::to_vec(&bad).unwrap()), &bad).unwrap_err(), &bad), EnvFault::Refused { code, .. } if code == "bad_credential"));
    let unknown = unexpected(ask(Op::Set, br#"{"tokens":[],"names":[],"later_field":[1]}"#));
    assert!(matches!(&unknown, EnvFault::Refused { code, .. } if code == "bad_request"), "{unknown:?}");
    assert_eq!(older(unknown.clone(), &req), EnvFault::NoCredentials);
    assert_eq!(older(EnvFault::OldImage, &req).to_string(), "the VM's image is older than credentials for Docker work");
    let without = SetRequest { credentials: &[], ..req };
    assert_eq!((older(unknown.clone(), &without), older(EnvFault::OldImage, &without)), (unknown, EnvFault::OldImage));
    // An old answer has no credentials, and names that are not the ones asked for are none.
    assert!(matches!(serde_json::from_str::<Reply>(r#"{"held":{"lines":[],"damaged":[]}}"#), Ok(Reply::Held { credentials, .. }) if credentials.is_empty()));
    for names in [&["ONE", "AI_DOCKER_SECRET_B", "AI_DOCKER_GIT_A"][..], &["ONE", "AI_DOCKER_GIT_A"], &["ONE"]] {
        assert!(named(Reply::Set { names: names.iter().map(|n| (*n).to_string()).collect() }, &req).is_err(), "{names:?}");
    }
    // What a VM may answer that is no credential.
    let line = credential_line;
    let good = checked_credentials(vec![line("AI_DOCKER_GIT_A", "a b"), line("AI_DOCKER_GIT_A", "c d"), line("PATH", "x"), line("AI_DOCKER_GIT_B", "a\nb"), line("AI_DOCKER_GIT_C", " ")]);
    assert_eq!(good, [line("AI_DOCKER_GIT_A", "a b")]);
}

/// The most a VM may answer is kept whole.
#[test]
fn every_line_a_file_may_hold_fits_the_answer() {
    use ai_env_relay_client::envfile::{Credential, Line, Reply};
    let name = |prefix: &str, i: usize| format!("{prefix}{i:0>width$}", width = agent_env::NAME_MAX);
    let lines: Vec<Line> = (0..TOKENS_MAX).map(|i| Line { name: name("", i), token: "x".repeat(TOKEN_MAX) }).collect();
    let credentials = (0..CREDENTIALS_MAX).map(|i| Credential { name: name("AI_DOCKER_REGISTRY_", i), value: "\"".repeat(VALUE_MAX) }).collect();
    let answer = serde_json::to_vec(&Reply::Held { damaged: Vec::new(), lines, credentials }).unwrap();
    assert!(answer.len() < ANSWER_MAX, "{} of {ANSWER_MAX}", answer.len());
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
    let (put, answered) = (named_put("ONE", NOW + 60, 1), |names: &[&str]| Reply::Set { names: names.iter().map(|n| (*n).to_string()).collect() });
    let set = |names: &[&str], count: usize| named(answered(names), &SetRequest { tokens: &vec![put.clone(); count], ..SetRequest::default() });
    assert_eq!(set(&["ONE", "TWO"], 2), Ok(vec!["ONE".to_string(), "TWO".to_string()]));
    for (names, count) in [(&["ONE"][..], 2), (&["ONE", "TWO"], 1), (&["one"], 1), (&["A=B"], 1), (&["A\nB"], 1)] {
        assert!(matches!(set(names, count), Err(EnvFault::Failed(_))), "{names:?} for {count}");
    }
    let request = serde_json::to_string(&SetRequest { tokens: &[Put { name: "ONE".into(), token: Secret::new("t".into()), place: Place::Free }], names: &["TWO".to_string()], credentials: &[] }).unwrap();
    assert_eq!(request, r#"{"tokens":[{"name":"ONE","token":"t","place":"free"}],"names":["TWO"]}"#, "what every image's command reads");
}

/// A VM that is the real shim in this process, behind the fake API: commands run on this computer, in [`RealVm::home`].
// `test` is said for `make lint`, which takes a listener outside the shim and the panel in a test alone.
#[cfg(all(test, feature = "shim"))]
pub(crate) struct RealVm {
    _dirs: [tempfile::TempDir; 2],
    /// The agent's home in it.
    pub home: std::path::PathBuf,
    /// The Mac's folder of ai-env.
    pub mac: std::path::PathBuf,
    pub shim: std::sync::Arc<crate::shim::health::ShimState>,
    pub api: std::sync::Arc<crate::bridge::api::FakeMicrovmApi>,
    pub vm: VmInfo,
    pub row: VmRow,
    app: std::net::SocketAddr,
}

#[cfg(all(test, feature = "shim"))]
impl RealVm {
    pub async fn start() -> RealVm {
        use crate::bridge::api::{FakeMicrovmApi, IdleSpec, RunSpec, FAKE_IMAGE_ARN};
        use crate::shim::health::{ProbeSpec, ShimOpts, ShimState};
        use std::io::{Read as _, Write as _};

        async fn serve(router: axum::Router) -> std::net::SocketAddr {
            let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(l, router.into_make_service_with_connect_info::<crate::shim::peer::Peer>()).await.unwrap() });
            addr
        }
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let [home, mac] = [&dirs[0], &dirs[1]].map(|d| std::fs::canonicalize(d.path()).unwrap());
        // SAFETY: getuid/getgid cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let shim = std::sync::Arc::new(ShimState::with("/nonexistent/claude".into(), ShimOpts { home: home.clone(), uid, gid, ..ShimOpts::default() }, ProbeSpec::default(), std::sync::Arc::new(crate::shim::sys::RealSys)));
        shim.set_bound();
        let (hooks, app) = (serve(crate::shim::hooks::router(shim.clone())).await, serve(crate::shim::health::router(shim.clone())).await);
        let api = std::sync::Arc::new(FakeMicrovmApi::new());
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
        let row = VmRow { id: vm.id.clone(), endpoint: Some(vm.endpoint.clone()), session_token: Some(session), ..VmRow::default() };
        RealVm { _dirs: dirs, home, mac, shim, api, vm, row, app }
    }

    pub fn ctx(&self) -> Ctx {
        let knobs = crate::bridge::lab::VmKnobs { fake_api: Some("/nonexistent/fake.json".into()), agent_addr: Some(self.app.to_string()), ..Default::default() };
        Ctx { paths: crate::bridge::config::Paths::from_root_and_env(self.mac.join("bridge"), None), cfg: crate::bridge::config::BridgeConfig::default(), knobs }
    }

    pub async fn end(self) {
        let _ = tokio::time::timeout(Duration::from_secs(6), self.shim.spawns.shutdown("test")).await;
    }
}

/// Commands through the real shim, in this process: one runs in the chat's directory with the request on its stdin alone;
/// its answer comes back; an exit of the argument parser is an old image, any other a failure with its first line; and no file
/// of the Mac's or the VM's home holds the token. The wrapper's own calls ([`VmEnv`]) send tokens and credentials and bring both
/// back, and hear of an image from before credentials.
// `test` is said for `make lint`, which takes a listener outside the shim and the panel in a test alone.
#[cfg(all(test, feature = "shim"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_gets_its_request_on_stdin_through_the_real_shim() {
    use crate::bridge::agent::{AgentTarget, RunPolicy};
    use crate::bridge::config::TransportCfg;
    use crate::bridge::transport::AgentDial;
    use std::os::unix::fs::PermissionsExt as _;

    let real = RealVm::start().await;
    let (dir, api, vm, ctx) = (real.home.clone(), &real.api, &real.vm, real.ctx());
    let session = real.row.session_token.clone().unwrap();
    let env = AgentEnv {
        api: &**api,
        ep: &**api,
        paths: &ctx.paths,
        target: AgentTarget { vm_id: vm.id.clone(), endpoint: vm.endpoint.clone(), session_token: Secret::new(session), vpc: false, shell: false },
        policy: RunPolicy::from_cfg(&TransportCfg::default(), &VmRow::default(), None),
        dial: AgentDial { local: Some(real.app) },
    };
    let program = dir.join("relay-mcp");
    let install = |text: &str| {
        std::fs::write(&program, text).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Its first start, without a limit: macOS looks at a new file then, for seconds on a busy Mac.
        assert_eq!(std::process::Command::new(&program).args(["--env-file", "old"]).status().unwrap().code(), Some(2));
    };
    // What it was given goes back in its answer: its arguments and directory as the names, a digest of its stdin as the third.
    install("#!/bin/sh\n[ \"$2\" = old ] && exit 2\n[ \"$2\" = bad ] && { echo 'broken here' >&2; exit 3; }\nprintf '{\"set\":{\"names\":[\"%s\",\"%s\",\"%s\"]}}\\n' \"$*\" \"$(pwd -P)\" \"$(shasum -a 256 | cut -c1-64)\"\n");
    let project = dir.join("project");
    std::fs::create_dir(&project).unwrap();
    let token = agent_token_at(&["app-logs"], "read", NOW + 60, 1);
    // Longer than one frame: every token a file may hold.
    let puts: Vec<Put> = (0..TOKENS_MAX).map(|i| Put { name: format!("N{i}"), token: Secret::new(token.clone()), place: Place::Free }).collect();
    let request = Secret::new(serde_json::to_vec(&SetRequest { tokens: &puts, ..SetRequest::default() }).unwrap());
    assert!(request.expose().len() > 2 * crate::wire::frame::CHUNK_MAX);
    OWN_PROGRAM.set(Some(program.display().to_string()));
    let ask = |op: &'static str| run(&env, BTreeMap::new(), project.to_str().unwrap(), op, &request);
    let Reply::Set { names } = ask("set").await.unwrap() else { panic!("the program's answer") };
    let digest: String = <sha2::Sha256 as sha2::Digest>::digest(request.expose()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(names, ["--env-file set".to_string(), project.display().to_string(), digest]);
    assert_eq!(ask("old").await.err(), Some(EnvFault::OldImage));
    assert_eq!(ask("bad").await.err(), Some(EnvFault::Failed("the command for the .env ended with 3: broken here".into())));

    // This one keeps its stdin and answers what a file holds.
    install("#!/bin/sh\n[ \"$2\" = old ] && exit 2\ncat > \"$0.$2\"\ncat \"$0.answer\"\n");
    let beside = |what: &str| std::path::PathBuf::from(format!("{}.{what}", program.display()));
    let answers = |answer: serde_json::Value| std::fs::write(beside("answer"), answer.to_string()).unwrap();
    let channel = VmEnv::new(real.ctx(), std::sync::Arc::clone(api), std::sync::Arc::clone(api), real.row.clone(), vm.clone(), project.display().to_string());
    let (value, puts) = (words(2), |value: &str| Puts { tokens: vec![named_put("ONE", NOW + 60, 1)], ..credential_puts("AI_DOCKER_GIT_A", value) });
    answers(serde_json::json!({"set": {"names": ["ONE", "AI_DOCKER_GIT_A"]}}));
    assert_eq!(channel.set(puts(&value)).await, Ok(vec!["ONE".to_string(), "AI_DOCKER_GIT_A".to_string()]));
    let asked: serde_json::Value = serde_json::from_slice(&std::fs::read(beside("set")).unwrap()).unwrap();
    assert!(asked == serde_json::json!({"tokens": [{"name": "ONE", "token": token, "place": "named"}], "names": [], "credentials": [{"name": "AI_DOCKER_GIT_A", "value": value, "place": "named"}]}), "what the command reads");
    answers(serde_json::json!({"refused": {"code": "bad_request", "message": "no request"}}));
    assert_eq!(channel.set(puts(&value)).await, Err(EnvFault::NoCredentials));
    answers(serde_json::json!({"held": {"lines": [{"name": "ONE", "token": token}], "damaged": [], "credentials": [{"name": "AI_DOCKER_GIT_A", "value": value}]}}));
    assert_eq!(channel.read().await, Ok(EnvLines { tokens: vec![line_of("ONE", NOW + 60, 1)], credentials: vec![credential_line("AI_DOCKER_GIT_A", &value)] }));
    for file in ["answer", "set", "read"] {
        std::fs::remove_file(beside(file)).unwrap();
    }
    let mut todo = vec![real.mac.clone(), dir];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => todo.push(e.path()),
                Ok(t) if t.is_file() => holds_no_token(&String::from_utf8_lossy(&std::fs::read(e.path()).unwrap_or_default()), &[&token]),
                _ => {}
            }
        }
    }
    real.end().await;
}
