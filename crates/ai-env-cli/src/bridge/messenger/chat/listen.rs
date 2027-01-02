//! The relay's events for the chat's name, as the pump needs them. [`Listener`] keeps the connection: it comes back by
//! itself, and it looks for a new token. Here is what is left: a message is its number, its sender and `again` from here on,
//! and the owner hears once of each thing that he has to do something about.
//!
//! The pump starts one [`Listening`] when Claude has answered `initialize` and the relay knows the name, and keeps it as long
//! as the chat has the name: also while the chat is parked, moves, or waits for a move. Dropping it ends the connection.
//! After [`Input::Elsewhere`] it says nothing any more; when the owner writes the name line again, a new one takes its place.
use super::state::Input;
use crate::bridge::messenger::client::{Client, Failure, Listener};
use crate::wire::time::rfc3339_utc;
use ai_env_messenger::wire::{Code, Event};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Instant};

/// So long before its token ends the owner hears of it, and not twice within this time.
const DAY_S: u64 = 86_400;
/// The pump may be behind by so many; what comes then waits in the connection, and at the relay.
const BEHIND_MAX: usize = 1_024;

/// What the pump has to do.
#[derive(Debug)]
pub enum News {
    /// [`super::state::HandOver::on`] has to hear it.
    Tell(Box<Input>),
    /// One line for the owner in Cursor.
    Note(String),
}

pub struct Listening {
    news: mpsc::Receiver<News>,
    task: tokio::task::AbortHandle,
}

impl Listening {
    /// Listens with the token of `client`, which is the one of `name`. Needs a tokio runtime.
    pub fn start(client: &Client, name: &str) -> Listening {
        let (tell, news) = mpsc::channel(BEHIND_MAX);
        let task = tokio::spawn(run(client.listen(), Ear::new(name), tell)).abort_handle();
        Listening { news, task }
    }

    /// The next one; it waits for ever when there is none any more. Nothing is lost when the call is given up and made again
    /// (`tokio::select!`).
    pub async fn next(&mut self) -> News {
        match self.news.recv().await {
            Some(news) => news,
            None => std::future::pending().await,
        }
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn run(mut listener: Listener, mut ear: Ear, tell: mpsc::Sender<News>) {
    while !ear.elsewhere {
        let due = ear.ending.as_ref().map(|e| e.due);
        let news = tokio::select! {
            event = listener.next() => ear.heard(Instant::now(), event),
            () = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => ear.token_ends(),
        };
        for one in news {
            if tell.send(one).await.is_err() {
                return;
            }
        }
    }
}

fn tell(input: Input) -> News {
    News::Tell(Box::new(input))
}

/// What the events mean; no I/O and no clock.
struct Ear {
    name: String,
    /// The line about the token's end that is still to come.
    ending: Option<Ending>,
    /// By the relay's clock: before that there is no other such line.
    quiet_until: u64,
    /// Another program has the name: the listener has ended.
    elsewhere: bool,
}

struct Ending {
    due: Instant,
    /// The same moment by the relay's clock, and when the token ends.
    unix: u64,
    exp: u64,
}

impl Ear {
    fn new(name: &str) -> Ear {
        Ear { name: name.to_string(), ending: None, quiet_until: 0, elsewhere: false }
    }

    fn heard(&mut self, now: Instant, event: Result<Event, Failure>) -> Vec<News> {
        match event {
            // At every new connection, so a Mac that slept, or a new token, sets the time anew.
            Ok(Event::Hello { now: unix, exp, .. }) => {
                let at = exp.saturating_sub(DAY_S).max(self.quiet_until).max(unix);
                let due = now.checked_add(Duration::from_secs(at - unix)).filter(|_| at < exp);
                self.ending = due.map(|due| Ending { due, unix: at, exp });
                vec![tell(Input::Connected)]
            }
            Ok(Event::Message(message)) => vec![tell(Input::Head { number: message.number, from: message.from, again: message.again })],
            Ok(Event::Withdrawn { number }) => vec![tell(Input::Withdrawn { number })],
            // The owner knows that he switched the messenger off, and a pause concerns those who send.
            Ok(Event::Bye { .. } | Event::Paused { .. } | Event::Tick | Event::Unknown) => vec![],
            Err(failure) if failure.code == Some(Code::Elsewhere) => {
                (self.elsewhere, self.ending) = (true, None);
                let name = &self.name;
                let text = format!("ai-env: another program receives the messages for `{name}` now. This chat gets them again when you write `messenger: {name}` as the first line of a message");
                vec![tell(Input::Elsewhere), News::Note(text)]
            }
            Err(failure) => {
                self.ending = None;
                vec![News::Note(self.trouble(&failure))]
            }
        }
    }

    /// The time of `ending` has come.
    fn token_ends(&mut self) -> Vec<News> {
        let Some(Ending { unix, exp, .. }) = self.ending.take() else { return vec![] };
        self.quiet_until = unix.saturating_add(DAY_S);
        vec![News::Note(format!("ai-env: the messenger token of `{}` ends at {}. Make a new one before: ai-env messenger tokens", self.name, rfc3339_utc(exp)))]
    }

    /// What does not pass by itself, and what the owner does about it.
    fn trouble(&self, failure: &Failure) -> String {
        let name = &self.name;
        let anew = "Make a new one: ai-env messenger tokens. This chat finds it by itself";
        let what = match failure.code {
            Some(Code::TokenEnded) => format!("its token has ended. {anew}"),
            Some(Code::TokenReplaced) => format!("a newer token of this name was used, and this one does not count any more. {anew}"),
            Some(Code::TokenRefused) => format!("the relay does not take its token. {anew}"),
            Some(Code::TokenRevoked) => format!("the name was revoked. To let it in again: ai-env messenger release {name}, then ai-env messenger tokens. This chat finds the new token by itself"),
            _ => failure.text.trim_end().trim_end_matches('.').to_string(),
        };
        format!("ai-env: no messages reach `{name}`: {what}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::messenger::client::{Relay, TokenSource};
    use crate::bridge::messenger::stand_in::server::{refusal, relays_own, Answer, Server};
    use crate::temp_values::temp_jwt;
    use crate::wire::redact::Secret;
    use crate::wire::time::unix_now;
    use ai_env_worker::certs::pem;
    use ai_env_worker::tls::relay_provider;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
    use tokio::time::timeout;

    const NOW: u64 = 1_798_000_000;

    fn hello(now: u64, exp: u64) -> Result<Event, Failure> {
        Ok(Event::Hello { name: "vm-1".into(), to: vec![], now, exp })
    }

    fn notes(news: &[News]) -> Vec<&str> {
        news.iter().filter_map(|n| if let News::Note(text) = n { Some(text.as_str()) } else { None }).collect()
    }

    #[test]
    fn the_owner_hears_of_the_tokens_end_a_day_before_and_once_a_day() {
        let (start, mut ear) = (Instant::now(), Ear::new("vm-1"));
        let due = |ear: &Ear| ear.ending.as_ref().map(|e| (e.due - start).as_secs());
        ear.heard(start, hello(NOW, NOW + 7 * DAY_S));
        assert_eq!(due(&ear), Some(6 * DAY_S));
        // The Mac slept for three days, in which this clock stood still; the new connection sets it right.
        ear.heard(start, hello(NOW + 3 * DAY_S, NOW + 7 * DAY_S));
        assert_eq!(due(&ear), Some(3 * DAY_S));
        assert_eq!(notes(&ear.token_ends()), [format!("ai-env: the messenger token of `vm-1` ends at {}. Make a new one before: ai-env messenger tokens", rfc3339_utc(NOW + 7 * DAY_S))]);
        assert!(due(&ear).is_none() && ear.token_ends().is_empty());
        // Each new connection of this day, and another short token; a line when a day has passed.
        ear.heard(start, hello(NOW + 6 * DAY_S + 60, NOW + 7 * DAY_S));
        assert_eq!(due(&ear), None);
        ear.heard(start, hello(NOW + 6 * DAY_S + 60, NOW + 7 * DAY_S + 3_600));
        assert_eq!(due(&ear), Some(DAY_S - 60));
        ear.heard(start, hello(NOW + 6 * DAY_S + 120, NOW + 14 * DAY_S));
        assert_eq!(due(&ear), Some(7 * DAY_S - 120));
        // A connection that begins on the last day, a token that has ended, and numbers that no relay sends.
        let mut late = Ear::new("vm-1");
        late.heard(start, hello(NOW, NOW + 60));
        assert_eq!(due(&late), Some(0));
        for (now, exp) in [(NOW, NOW), (NOW, 0), (0, u64::MAX), (u64::MAX, u64::MAX), (u64::MAX, 0)] {
            late.heard(start, hello(now, exp));
            late.token_ends();
        }
    }

    #[test]
    fn each_trouble_is_one_line_that_says_what_the_owner_does() {
        for (failure, does) in [
            (Failure::of(Code::TokenEnded, "e"), "ai-env messenger tokens."),
            (Failure::of(Code::TokenReplaced, "e"), "ai-env messenger tokens."),
            (Failure::of(Code::TokenRefused, "e"), "ai-env messenger tokens."),
            (Failure::of(Code::TokenRevoked, "e"), "ai-env messenger release vm-1, then ai-env messenger tokens."),
            (Failure::here("there is no token here: the owner makes one with ai-env messenger tokens"), "there is no token here: the owner makes one with ai-env messenger tokens"),
        ] {
            let mut ear = Ear::new("vm-1");
            ear.heard(Instant::now(), hello(NOW, NOW + DAY_S));
            let news = ear.heard(Instant::now(), Err(failure));
            let line = notes(&news)[0];
            assert!(news.len() == 1 && line.starts_with("ai-env: no messages reach `vm-1`: ") && line.contains(does) && !line.contains('\n'), "{line}");
            assert!(ear.ending.is_none(), "this token's end is no news any more");
        }
    }

    // ---- with a relay ----

    struct Held(Mutex<String>);

    impl TokenSource for Held {
        fn token(&self) -> Result<Secret<String>, Failure> {
            Ok(Secret::new(self.0.lock().unwrap().clone()))
        }
    }

    fn jwt() -> String {
        temp_jwt()
    }

    /// A relay that gives each connection the next of `answers`, and then no more; and who listens there.
    async fn listening(answers: Vec<Answer>) -> (Server, Arc<Held>, Listening) {
        let answers = Mutex::new(answers.into_iter());
        let server = Server::start(relays_own(), relay_provider(), move |_, asked| {
            assert_eq!(asked.line, "GET /v1/listen");
            answers.lock().unwrap().next().unwrap_or(Answer::Silent)
        })
        .await;
        let relay = Relay { address: server.address.ip(), port: server.address.port(), relay_id: "ai-env-relay".into(), authority: pem("CERTIFICATE", &server.authority) };
        let held = Arc::new(Held(Mutex::new(jwt())));
        let listening = Listening::start(&Client::quick(&relay, held.clone()), "vm-1");
        (server, held, listening)
    }

    fn lines() -> (UnboundedSender<String>, Answer) {
        let (say, lines) = unbounded_channel();
        (say, Answer::Lines(lines))
    }

    fn say(to: &UnboundedSender<String>, event: &Value) {
        to.send(format!("{event}\n")).unwrap();
    }

    fn says_hello(to: &UnboundedSender<String>, left: u64) {
        let now = unix_now();
        say(to, &json!({"ev": "hello", "name": "vm-1", "to": ["lead"], "now": now, "exp": now + left}));
    }

    fn message(number: u64, again: bool) -> Value {
        json!({"ev": "message", "number": number, "from": "lead", "to": ["vm-1"], "kind": "text", "text": "the words", "files": [], "stored_at": NOW, "again": again})
    }

    /// The next one in a few words.
    async fn next(listening: &mut Listening) -> String {
        match timeout(Duration::from_secs(20), listening.next()).await.expect("it comes") {
            News::Tell(input) => format!("{input:?}"),
            News::Note(text) => text,
        }
    }

    async fn nothing(listening: &mut Listening) -> bool {
        timeout(Duration::from_millis(300), listening.next()).await.is_err()
    }

    #[tokio::test]
    async fn the_pump_hears_numbers_and_senders_and_never_a_text() {
        let ((one, first), (two, second)) = (lines(), lines());
        let (server, _, mut l) = listening(vec![first, second]).await;
        says_hello(&one, 7 * DAY_S);
        for event in [message(3, false), message(4, true), json!({"ev": "paused", "from": "lead", "to": "vm-1", "until": NOW}), json!({"ev": "tick"}), json!({"ev": "of a newer relay"}), json!({"ev": "withdrawn", "number": 3})] {
            say(&one, &event);
        }
        for heard in ["Connected", r#"Head { number: 3, from: "lead", again: false }"#, r#"Head { number: 4, from: "lead", again: true }"#, "Withdrawn { number: 3 }"] {
            assert_eq!(next(&mut l).await, heard);
        }
        // A lost connection is no news for the owner.
        drop(one);
        says_hello(&two, 7 * DAY_S);
        say(&two, &message(5, false));
        assert_eq!((next(&mut l).await, next(&mut l).await), ("Connected".into(), r#"Head { number: 5, from: "lead", again: false }"#.into()));
        assert_eq!((server.connected(), server.ended()), (2, 1));
        drop(l);
        timeout(Duration::from_secs(20), async { while server.ended() < 2 { sleep_until(Instant::now() + Duration::from_millis(5)).await } }).await.expect("the connection ends with it");
    }

    #[tokio::test]
    async fn when_another_program_has_the_name_there_is_one_line_and_no_new_try() {
        let (one, first) = lines();
        let (server, held, mut l) = listening(vec![first]).await;
        says_hello(&one, 7 * DAY_S);
        say(&one, &json!({"ev": "bye", "code": "elsewhere"}));
        assert_eq!((next(&mut l).await, next(&mut l).await), ("Connected".into(), "Elsewhere".into()));
        assert_eq!(next(&mut l).await, "ai-env: another program receives the messages for `vm-1` now. This chat gets them again when you write `messenger: vm-1` as the first line of a message");
        *held.0.lock().unwrap() = jwt();
        assert!(nothing(&mut l).await && server.connected() == 1);
    }

    #[tokio::test]
    async fn a_refused_token_is_one_line_and_the_next_token_goes_on() {
        let (two, second) = lines();
        let (server, held, mut l) = listening(vec![refusal(Code::TokenReplaced, "a newer one was shown"), second]).await;
        assert!(next(&mut l).await.starts_with("ai-env: no messages reach `vm-1`: a newer token of this name was used"));
        assert!(nothing(&mut l).await && server.lines().len() == 1);
        *held.0.lock().unwrap() = jwt();
        says_hello(&two, 7 * DAY_S);
        assert_eq!(next(&mut l).await, "Connected");
        // The messenger is switched off: the owner did that himself.
        say(&two, &json!({"ev": "bye", "code": "off"}));
        assert!(nothing(&mut l).await);
    }

    #[tokio::test]
    async fn the_line_about_the_tokens_end_comes_in_its_time() {
        let (one, first) = lines();
        let (_server, _, mut l) = listening(vec![first]).await;
        says_hello(&one, DAY_S + 10);
        assert_eq!(next(&mut l).await, "Connected");
        // A busy machine needs some of the 10 seconds until here; from here on nobody waits for them.
        tokio::time::pause();
        assert!(nothing(&mut l).await);
        assert!(next(&mut l).await.starts_with("ai-env: the messenger token of `vm-1` ends at 2"));
        assert!(nothing(&mut l).await);
    }

    #[tokio::test]
    async fn a_pump_that_is_behind_gets_every_message_in_order() {
        let (one, first) = lines();
        let (_server, _, mut l) = listening(vec![first]).await;
        says_hello(&one, 7 * DAY_S);
        let all = BEHIND_MAX as u64 + 200;
        for number in 1..=all {
            say(&one, &message(number, false));
        }
        timeout(Duration::from_secs(20), async { while l.news.len() < BEHIND_MAX { sleep_until(Instant::now() + Duration::from_millis(5)).await } }).await.expect("as many as there is room for");
        assert!(nothing_more(&l).await, "and no more");
        assert_eq!(next(&mut l).await, "Connected");
        for number in 1..=all {
            assert_eq!(next(&mut l).await, format!(r#"Head {{ number: {number}, from: "lead", again: false }}"#));
        }
    }

    async fn nothing_more(l: &Listening) -> bool {
        sleep_until(Instant::now() + Duration::from_millis(100)).await;
        l.news.len() == BEHIND_MAX
    }
}
