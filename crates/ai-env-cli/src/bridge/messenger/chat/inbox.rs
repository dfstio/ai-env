//! The messages of the agent that a chat is: the listener, what is decided about each message, and the calls of the relay
//! that this needs. The chat has one [`Inbox`] for a name, from the first moment when Claude has answered `initialize` and
//! the relay knows the name, until the chat gives the name up.
use super::listen::{Listening, News};
use super::state::{Do, Facts, HandOver, Input, Now};
use super::Out;
use crate::bridge::messenger::client::{Client, Failure};
use crate::wire::time::unix_now;
use ai_env_messenger::wire::State;
use std::collections::HashMap;
use tokio::task::{Id, JoinSet};
use tokio::time::{sleep_until, Instant};

pub struct Inbox {
    name: String,
    client: Client,
    hand: HandOver,
    listening: Listening,
    /// The calls of the relay that are under way, each with what it says at its end.
    calls: JoinSet<Input>,
    /// What counts for a call whose task fails.
    failed: HashMap<Id, Input>,
}

impl Inbox {
    /// `client` holds the token of `name`.
    pub fn open(name: &str, client: Client) -> Inbox {
        let hand = HandOver::new(Box::new(|| uuid::Uuid::now_v7().to_string()));
        Inbox { name: name.to_string(), listening: Listening::start(&client, name), client, hand, calls: JoinSet::new(), failed: HashMap::new() }
    }

    /// Takes the name back from a program that listens for it now. What Claude has goes on.
    pub fn listen_again(&mut self) {
        self.listening = Listening::start(&self.client, &self.name);
    }

    /// The next one. Dropped and asked again, it loses nothing.
    pub async fn next(&mut self) -> News {
        let due = self.hand.wake_at().map(Instant::from_std);
        let time = async {
            match due {
                Some(due) => sleep_until(due).await,
                None => std::future::pending().await,
            }
        };
        let input = tokio::select! {
            biased;
            Some(end) = self.calls.join_next_with_id() => match end {
                Ok((call, input)) => {
                    self.failed.remove(&call);
                    input
                }
                Err(e) => self.failed.remove(&e.id()).unwrap_or(Input::Look),
            },
            news = self.listening.next() => return news,
            () = time => Input::Look,
        };
        News::Tell(Box::new(input))
    }

    /// Is a message open that a lost process worked on?
    pub fn begun(&self) -> bool {
        self.hand.begun()
    }

    /// Something happened: what the pump has to do.
    pub(crate) fn on(&mut self, facts: Facts<'_>, input: Input) -> Vec<Out> {
        let now = Now { at: Instant::now().into_std(), unix: unix_now() };
        let all = self.hand.on(now, facts, input);
        all.into_iter().filter_map(|what| self.done(what)).collect()
    }

    /// Asks the relay what it is to be asked; the rest is the pump's.
    fn done(&mut self, what: Do) -> Option<Out> {
        let client = self.client.clone();
        let lost = || Failure::here("ai-env could not finish this request");
        let (call, failed) = match what {
            Do::Fetch { number } => {
                let call = self.calls.spawn_local(async move { Input::Fetched { number, answer: client.get(number).await } });
                (call, Input::Fetched { number, answer: Err(lost()) })
            }
            Do::Report { number, state } => {
                let call = self.calls.spawn_local(async move { Input::Reported { number, state, answer: client.report(number, state).await } });
                (call, Input::Reported { number, state, answer: Err(lost()) })
            }
            other => return out(other),
        };
        self.failed.insert(call.id(), failed);
        None
    }

    /// The chat is not this agent any more. The relay hears of what has ended; nobody waits for its answer. And the lines that
    /// Claude works on all the same.
    pub(crate) fn leave(self, facts: Facts<'_>) -> (Vec<Out>, Vec<String>) {
        let mut ends: Vec<(u64, State)> = Vec::new();
        let mut outs = Vec::new();
        let (all, works) = self.hand.leave(facts);
        for what in all {
            match what {
                Do::Report { number, state } => ends.push((number, state)),
                other => outs.extend(out(other)),
            }
        }
        let client = self.client;
        tokio::task::spawn_local(async move {
            for (number, state) in ends {
                let _ = client.report(number, state).await;
            }
        });
        (outs, works)
    }
}

/// What the pump does itself; the relay's part is none of it.
fn out(what: Do) -> Option<Out> {
    match what {
        Do::Fetch { .. } | Do::Report { .. } => None,
        Do::Ask { id } => Some(Out::Status { id }),
        Do::Give { uuid, line, again } => Some(Out::Give { uuid, line, again }),
        Do::Cancel { id, uuid } => Some(Out::Cancel { id, uuid }),
        Do::Retire { uuid } => Some(Out::Retire { uuid }),
        Do::Note(text) => Some(Out::Note(text)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::messenger::chat::rig::{usual, Rig};
    use crate::bridge::messenger::chat::state::Heard;

    /// A call whose task ends without an answer counts as one that the relay did not serve: the message is tried again after a
    /// pause, and the chat has no call that never ends.
    #[test]
    fn a_call_whose_task_fails_is_an_unanswered_one() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let rig = Rig::start(|_, asked| usual(asked)).await;
            let mut inbox = Inbox::open("vm-1", rig.folder.client("vm-1").unwrap());
            let ready = Facts { running: true, ready: true, ..Facts::default() };
            let outs = inbox.on(ready, Input::Head { number: 1, from: "lead".into(), again: false });
            let [Out::Status { id }] = &outs[..] else { panic!("{outs:?}") };
            assert!(inbox.on(ready, Input::Heard(Heard::Answer { id: id.clone(), cancelled: false })).is_empty());
            assert_eq!(inbox.failed.len(), 1);
            inbox.calls.abort_all();
            let News::Tell(input) = inbox.next().await else { panic!("a note") };
            assert!(matches!(&*input, Input::Fetched { number: 1, answer: Err(_) }), "{input:?}");
            // The same message is prepared again when its time has come, and nothing else has to happen for it. The clock stands
            // still from before the pause begins.
            tokio::time::pause();
            let start = Instant::now();
            assert!(inbox.on(ready, *input).is_empty() && inbox.failed.is_empty());
            let outs = loop {
                let News::Tell(input) = inbox.next().await else { continue };
                let outs = inbox.on(ready, *input);
                if !outs.is_empty() {
                    break outs;
                }
            };
            assert!(matches!(&outs[..], [Out::Status { .. }]) && start.elapsed().as_secs() == 30, "{outs:?} after {:?}", start.elapsed());
        });
    }
}
