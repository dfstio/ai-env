//! `ai-env messenger tokens [--only NAME…] [--yes]`: signs a token for each agent of `agents.toml`, all with one touch, and
//! shows them to the relay, which ends the older ones.
//!
//! The order, so that a run that was cut anywhere is finished by the next one:
//!
//! 1. What differs from the last signature is shown where the question will be, the relay's clock is compared, and the owner is
//!    asked. The clocks are compared also when nothing is to be signed: a relay with another time would refuse a good token.
//! 2. One touch signs all. Each token is verified as the relay does it.
//! 3. `signed.json` gets all of them at once. From here on no second touch is needed.
//! 4. Each token goes to its file, then `state.json` names them as waiting for the relay, then `signed.json` goes
//!    ([`settle`], with which every run begins).
//! 5. Each is shown to the relay. What the relay did not see yet stays waiting, and the next run shows it again without a new
//!    signature, while it has more than 6 days left and still says what `agents.toml` says.
use super::agents::{Agent, Agents};
use super::client::{Client, Failure, NoClock, Relay, TokenFile, TokenSource as _};
use super::paths::Folder;
use super::{agent_name, listed, stack};
use crate::bridge::audit::event::MESSENGER_TOKEN;
use crate::bridge::config::{BridgeConfig, Paths};
use crate::bridge::infra::InfraState;
use crate::bridge::registry::{read_regular_file, remove_if_present};
use crate::bridge::relay::cli::{audit, runtime, say, HINT};
use crate::bridge::relay::signer::{Helper, Signed as Answered, BATCH_MAX, REASON_MAX};
use crate::bridge::relay::token::{signing_key, Record};
use crate::bridge::relay::token_key::{usable, AgentKeys};
use crate::bridge::relay::way;
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::time::{rfc3339_utc, unix_now};
use ai_env_messenger::limits::{CLOCK_SKEW_S, TOKEN_TTL_S};
use ai_env_messenger::token::{self, Claims};
use ai_env_messenger::wire::Code;
use ai_env_worker::agent_jwt::{Revoked, RingKey};
use ai_env_worker::agent_lists::ACTIVE;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

const WHAT: &str = "messenger tokens";
/// A token that the relay did not see yet is shown again, not signed again, while it has more than this left.
const KEEP_S: u64 = 6 * 86_400;

/// A name's row in `state.json`: its token that was signed last, without the token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
    pub kid: String,
    pub to: Vec<String>,
    pub per_hour: u32,
    /// The relay has not seen it yet.
    #[serde(default)]
    pub waiting: bool,
    /// The owner revoked the name since: the relay takes this token no more, also after the release.
    #[serde(default)]
    pub revoked: bool,
}

/// `state.json`. A name that left `agents.toml` stays until its token's end: until then no token of it may be older.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    v: u32,
    pub agents: BTreeMap<String, Signed>,
}

/// `signed.json`: rows with their tokens.
#[derive(serde::Serialize, serde::Deserialize)]
struct Fresh {
    token: String,
    row: Signed,
}

impl Signed {
    /// Whether it was signed for a time that is still to come, by more than two clocks may differ.
    fn is_ahead(&self, now: u64) -> bool {
        self.iat >= now + CLOCK_SKEW_S
    }
}

impl State {
    /// Empty when there is none; exit 1 when it does not parse.
    pub fn load(folder: &Folder) -> Result<State> {
        let path = folder.state();
        let Some(text) = read_regular_file(&path)? else { return Ok(State { v: 1, agents: BTreeMap::new() }) };
        let state: State = serde_json::from_str(&text).map_err(|e| CliError::Msg(format!("{}: {e}: move it away and run ai-env messenger tokens, which signs every token anew", path.display())))?;
        if state.v != 1 {
            return Err(CliError::Msg(format!("{}: its v is {}, which this ai-env does not know", path.display(), state.v)));
        }
        Ok(state)
    }

    pub(super) fn save(&self, folder: &Folder) -> Result<()> {
        folder.write(&folder.state(), &json(self)?)
    }
}

fn json(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string_pretty(value).map(|text| text + "\n").map_err(|e| CliError::Msg(format!("{WHAT}: {e}")))
}

/// The state, once what a run that was cut left in `signed.json` is in its place. Doing it twice changes nothing. For the
/// holder of the folder's lock.
pub(super) fn settle(folder: &Folder) -> Result<State> {
    let mut state = State::load(folder)?;
    let path = folder.signed();
    if let Some(text) = read_regular_file(&path)? {
        let fresh: BTreeMap<String, Fresh> = serde_json::from_str(&text).map_err(|e| CliError::Msg(format!("{}: {e}: move it away and run ai-env messenger tokens again", path.display())))?;
        for (name, Fresh { token, row }) in fresh {
            folder.write(&folder.token(agent_name(WHAT, &name)?), &format!("{token}\n"))?;
            state.agents.insert(name, row);
        }
        state.save(folder)?;
        remove_if_present(&path)?;
    }
    Ok(state)
}

/// How this Mac reaches the relay and knows it, all of it on this Mac: through its own tunnel ([`way`]), its id from
/// `[relay].relay_id`, its authority from `state/relay-ca.der`, which `ai-env relay tls init` wrote. The messenger's port is
/// at the relay without a public address alone, which `state/infra.toml` tells.
fn relay_of(paths: &Paths, cfg: &BridgeConfig, state: &InfraState) -> Result<Relay> {
    cfg.validate_relay()?;
    let (file, entrances) = (paths.infra_state(), state.relay_entrances.as_deref().unwrap_or("public"));
    if !way::is_private(entrances) {
        return Err(CliError::Msg(format!("{WHAT}: the messenger needs the new relay, the one without a public address, and {} says relay_entrances = {entrances:?}. Once it runs: {HINT}", file.display())));
    }
    if state.bastion_ipv4.is_none() {
        return Err(CliError::Msg(format!("{WHAT}: {} has no bastion_ipv4, and without a bastion only MicroVMs reach the relay. If the stack has one: {HINT}", file.display())));
    }
    let authority = crate::bridge::relay::tls::ca_pem(paths)?;
    Ok(Relay { address: Ipv4Addr::LOCALHOST.into(), port: way::PORT, relay_id: cfg.relay.relay_id.clone(), authority })
}

/// `ai-env messenger tokens`.
pub(super) fn cmd_tokens(store: &Keystore, only: &[String], yes: bool) -> Result<()> {
    let (ctx, _) = stack(WHAT)?;
    let folder = Folder::of(store);
    let agents = Agents::load(&folder.agents())?;
    let relay = relay_of(&ctx.paths, &ctx.cfg, &ctx.state)?;
    let keys = AgentKeys::load(store.root())?;
    let (key, published) = signing_key(WHAT, &keys, &Record::load(&ctx.paths)?)?;
    let helper = Helper::find().map_err(|e| e.into_cli(WHAT))?;
    usable(&helper, key, ACTIVE, WHAT)?;
    // Of nobody yet: the relay's clock needs no token.
    let client = Client::new(relay.clone(), Arc::new(TokenFile(folder.token("nobody")))).map_err(|f| CliError::Msg(format!("{WHAT}: {f}")))?;
    let run = Run {
        client,
        paths: &ctx.paths,
        folder: &folder,
        agents: &agents,
        only,
        relay,
        key: RingKey { iss: key.iss.clone(), kid: key.kid.clone(), key: key.public.clone(), not_after: published.not_after_unix(), allow: None, restricted: Vec::new() },
        sign: &|reason, inputs| helper.sign(&key.blob, reason, inputs),
        ask: &|question| if yes { Ok(true) } else { crate::ceremony::typed_yes(question) },
        // Whoever answers the question has to see what it is about, also when stdout goes to a file.
        show: &|line| if yes { say(line) } else { crate::ceremony::tty_print(&format!("{line}\n")) },
        say: &say,
    };
    runtime()?.block_on(run.go())
}

/// One touch: the dialog's text and what is signed; a signature for each.
type Sign<'a> = &'a dyn Fn(&str, &[String]) -> Answered<Vec<Vec<u8>>>;

/// One run, with what it needs of this Mac.
struct Run<'a> {
    /// Its [`Client::holder`] shows each token.
    client: Client,
    paths: &'a Paths,
    folder: &'a Folder,
    agents: &'a Agents,
    /// The names to do; empty for all.
    only: &'a [String],
    relay: Relay,
    /// The signing key, as the relay knows it.
    key: RingKey,
    sign: Sign<'a>,
    ask: &'a dyn Fn(&str) -> Result<bool>,
    /// Tells what the question is about, in the place where it is asked.
    show: &'a dyn Fn(&str),
    /// Tells what was done.
    say: &'a dyn Fn(&str),
}

/// One name of a run.
struct Row<'a> {
    name: &'a str,
    agent: &'a Agent,
    /// Its last token.
    before: Option<&'a Signed>,
    /// What is to be signed; none when its last token only has to be shown.
    claims: Option<Claims>,
}

impl Run<'_> {
    async fn go(self) -> Result<()> {
        for name in self.only {
            if !self.agents.0.contains_key(agent_name(WHAT, name)?) {
                return Err(CliError::Usage(format!("{WHAT}: --only {name}: {} has no table [agent.{name}]", self.folder.agents().display())));
            }
        }
        let _held = self.folder.hold()?;
        let mut state = settle(self.folder)?;
        self.folder.write(&self.folder.relay(), &json(&self.relay)?)?;
        let last = state.clone();
        let rows = self.rows(&last, unix_now())?;
        let gone: Vec<(&String, &Signed)> = if self.only.is_empty() { last.agents.iter().filter(|(name, _)| !self.agents.0.contains_key(*name)).collect() } else { Vec::new() };
        for line in self.difference(&rows, &gone, unix_now()) {
            (self.show)(&line);
        }
        let silent = self.compare_clocks().await?;
        let to_sign: Vec<&Row<'_>> = rows.iter().filter(|row| row.claims.is_some()).collect();
        self.look_ahead(&to_sign, silent.as_ref(), unix_now())?;
        if !to_sign.is_empty() {
            if let Some(failure) = &silent {
                (self.show)(&format!("The relay cannot be reached now ({failure}). The tokens can be signed all the same; they are kept here until a later run shows them to it."));
            }
            if !(self.ask)(&format!("Sign {}?", counted(to_sign.len())))? {
                (self.say)("Nothing was signed and nothing was changed.");
                return Err(CliError::Cancelled);
            }
            let fresh = self.signed(&to_sign)?;
            self.folder.write(&self.folder.signed(), &json(&fresh)?)?;
            state = settle(self.folder)?;
        }
        for (name, row) in gone {
            remove_if_present(&self.folder.token(name))?;
            if row.exp <= unix_now() {
                state.agents.remove(name);
            }
        }
        self.show(&rows, &mut state, silent).await
    }

    /// What each name of this run needs.
    fn rows<'r>(&'r self, last: &'r State, now: u64) -> Result<Vec<Row<'r>>> {
        let refuse = |why: String| CliError::Msg(format!("{WHAT}: {why}"));
        let mut rows = Vec::new();
        for (name, agent) in self.agents.0.iter().filter(|(name, _)| self.only.is_empty() || self.only.contains(name)) {
            let before = last.agents.get(name);
            if before.is_some_and(|before| self.waits(name, agent, before, now)) {
                rows.push(Row { name, agent, before, claims: None });
                continue;
            }
            // Of two tokens of a name the later one counts, so a new one is never older, whatever this Mac's clock says. A last
            // one of a time to come does not count here: `look_ahead` decides about it.
            let iat = before.filter(|before| !before.is_ahead(now)).map_or(now, |before| now.max(before.iat + 1));
            let exp = iat + TOKEN_TTL_S;
            if exp > self.key.not_after {
                return Err(refuse(format!("the published key ends {}, before the tokens would ({}): ai-env as deployer -- ai-env relay token-key publish", rfc3339_utc(self.key.not_after), rfc3339_utc(exp))));
            }
            let (iss, aud, jti) = (self.key.iss.clone(), token::audience(&self.relay.relay_id), uuid::Uuid::now_v7().to_string());
            rows.push(Row { name, agent, before, claims: Some(Claims { iss, sub: name.clone(), aud, iat, exp, ttl: TOKEN_TTL_S, jti, per_hour: agent.per_hour, to: agent.to.clone() }) });
        }
        Ok(rows)
    }

    /// Whether the last token of `name` is still to be shown to the relay, and good enough for that: it is in its file, of the
    /// present key and relay, has the present rights and more than [`KEEP_S`] left.
    fn waits(&self, name: &str, agent: &Agent, before: &Signed, now: u64) -> bool {
        let same = |c: &Claims| c.sub == name && c.jti == before.jti && c.to == agent.to && c.per_hour == agent.per_hour && c.exp > now + KEEP_S;
        before.waiting && TokenFile(self.folder.token(name)).token().is_ok_and(|token| self.verified(token.expose(), now).is_some_and(|claims| same(&claims)))
    }

    /// The claims of a token that the relay would take from this key.
    fn verified(&self, token: &str, now: u64) -> Option<Claims> {
        token::verify(token, std::slice::from_ref(&self.key), &Revoked::default(), &self.relay.relay_id, now).ok().map(|v| v.claims)
    }

    /// Everything that this run changes, a line for each name, then what the owner may have overlooked.
    fn difference(&self, rows: &[Row<'_>], gone: &[(&String, &Signed)], now: u64) -> Vec<String> {
        let mut lines = Vec::new();
        let (mut renewed, mut kept) = (Vec::new(), Vec::new());
        for Row { name, agent, before, claims } in rows {
            let of = |names: Vec<&String>| listed(names);
            match before {
                _ if claims.is_none() => kept.push(*name),
                None => lines.push(format!("new:     {} may write to {} ({} messages an hour to each)", listed([name]), listed(&agent.to), agent.per_hour)),
                Some(before) => {
                    let more = agent.to.iter().filter(|to| !before.to.contains(to)).collect::<Vec<_>>();
                    let less = before.to.iter().filter(|to| !agent.to.contains(to)).collect::<Vec<_>>();
                    let mut changes = Vec::new();
                    if !more.is_empty() {
                        changes.push(format!("may now write to {} too", of(more)));
                    }
                    if !less.is_empty() {
                        changes.push(format!("may no longer write to {}", of(less)));
                    }
                    if before.per_hour != agent.per_hour {
                        changes.push(format!("gets {} messages an hour to each name instead of {}", agent.per_hour, before.per_hour));
                    }
                    if changes.is_empty() {
                        renewed.push(*name);
                    } else {
                        lines.push(format!("changed: {} {}", listed([name]), changes.join("; ")));
                    }
                }
            }
        }
        for (name, row) in gone {
            let end = if row.exp <= now || row.revoked { "its last token has ended".to_string() } else { format!("its last token runs until {} unless you end it: ai-env messenger revoke {name}", rfc3339_utc(row.exp)) };
            lines.push(format!("removed: {} is not in agents.toml any more: it gets no new token; {end}", listed([name])));
        }
        if !renewed.is_empty() {
            lines.push(format!("renewed: {}: the same rights as before", listed(&renewed)));
        }
        if !kept.is_empty() {
            lines.push(format!("kept:    {}: signed before, but the relay has not seen it yet; it needs no new signature", listed(&kept)));
        }
        for (name, from) in self.agents.without_a_table() {
            lines.push(format!("warning: {} may write to {}, which has no table in agents.toml: nobody can read there until it has one", listed(from), listed([name])));
        }
        lines
    }

    /// Stops before the touch when the two clocks differ too much for a token to be good. Why the relay does not answer, if it
    /// does not: the tokens can wait for it.
    async fn compare_clocks(&self) -> Result<Option<Failure>> {
        let theirs = self.client.clock().await;
        let ours = unix_now();
        let theirs = match theirs {
            Ok(theirs) => theirs,
            Err(NoClock::Silent(failure)) => return Ok(Some(failure)),
            Err(NoClock::Certificate(failure)) => {
                let why = format!("the relay's certificate is not good at the time that this Mac's clock shows, {} ({failure})", rfc3339_utc(ours));
                return Err(CliError::Msg(format!("{WHAT}: {why}. Nothing was signed. If this clock is wrong, set it first; if it is right, the relay needs a new certificate: ai-env as deployer -- ai-env relay tls rotate")));
            }
        };
        if theirs.abs_diff(ours) > CLOCK_SKEW_S {
            return Err(CliError::Msg(format!("{WHAT}: this Mac's clock says {} and the relay's says {}: more than {CLOCK_SKEW_S} s apart, so the tokens would be refused or end too early. Nothing was signed; set the clock first", rfc3339_utc(ours), rfc3339_utc(theirs))));
        }
        Ok(None)
    }

    /// Stops before the touch when the last token of one of `rows` was signed for a time to come and a new one with the present
    /// time would not do. A clock was wrong, then or now, and the relay tells which: when it agrees with this Mac's, it has never
    /// taken that token, since it takes none of a time to come. So a new one can have the present time, unless the name was
    /// revoked since: that entry has the time of the token that it ends, and nothing older counts.
    fn look_ahead(&self, rows: &[&Row<'_>], silent: Option<&Failure>, now: u64) -> Result<()> {
        for row in rows {
            let Some(before) = row.before.filter(|before| before.is_ahead(now)) else { continue };
            let (name, until) = (listed([row.name]), rfc3339_utc(before.iat));
            let why = match silent {
                Some(failure) => format!("and the relay cannot be asked which of the two is wrong ({failure}). If this clock is, set it; if it is right, run this again when the relay answers"),
                None if before.waiting => continue,
                None => format!("and than the relay's: it was signed with a wrong clock. {name} was revoked after that, so the relay takes no token of this name before {until}. To go on now, give this agent another name in agents.toml"),
            };
            return Err(CliError::Msg(format!("{WHAT}: the last token of {name} was signed for {until}, which is later than this Mac's clock ({}) {why}. Nothing was signed", rfc3339_utc(now))));
        }
        Ok(())
    }

    /// The tokens of `rows`, signed and verified: one touch for up to [`BATCH_MAX`].
    fn signed(&self, rows: &[&Row<'_>]) -> Result<BTreeMap<String, Fresh>> {
        let claims: Vec<&Claims> = rows.iter().filter_map(|row| row.claims.as_ref()).collect();
        let refuse = |why: String| CliError::Msg(format!("{WHAT}: {why}"));
        let inputs = claims.iter().map(|c| token::signing_input(&self.key.kid, c).map_err(|fault| refuse(format!("the rights of {} make no valid token ({fault})", listed([&c.sub]))))).collect::<Result<Vec<_>>>()?;
        let record = |outcome: &str| {
            for c in &claims {
                audit(self.paths, MESSENGER_TOKEN, &[("outcome", outcome.to_string()), ("agent", c.sub.clone()), ("jti", c.jti.clone()), ("kid", self.key.kid.clone()), ("to", c.to.len().to_string()), ("exp", rfc3339_utc(c.exp)), ("batch", claims.len().to_string())]);
            }
        };
        let mut signatures = Vec::new();
        for (batch, claims) in inputs.chunks(BATCH_MAX).zip(claims.chunks(BATCH_MAX)) {
            signatures.extend((self.sign)(&reason(claims), batch).map_err(|e| {
                record(e.fault.outcome());
                e.into_cli(WHAT)
            })?);
        }
        let mut fresh = BTreeMap::new();
        for ((c, input), signature) in claims.iter().zip(&inputs).zip(&signatures) {
            let token = token::assemble(input, signature);
            if self.verified(&token, unix_now()).as_ref() != Some(*c) {
                record("failed");
                return Err(refuse(format!("what was signed for {} is no token of the key {}: nothing was kept", listed([&c.sub]), self.key.kid)));
            }
            let row = Signed { iat: c.iat, exp: c.exp, jti: c.jti.clone(), kid: self.key.kid.clone(), to: c.to.clone(), per_hour: c.per_hour, waiting: true, revoked: false };
            fresh.insert(c.sub.clone(), Fresh { token, row });
        }
        record("signed");
        Ok(fresh)
    }

    /// Shows the token of each of `rows` to the relay; exit 1 when it did not take all of them. A relay that was `silent` a
    /// moment ago is not asked again.
    async fn show(&self, rows: &[Row<'_>], state: &mut State, mut silent: Option<Failure>) -> Result<()> {
        let (mut kept, mut refused) = (Vec::new(), Vec::new());
        for Row { name, .. } in rows {
            // A relay that did not answer for one name would let every other one wait as long.
            if silent.is_some() {
                kept.push(*name);
                continue;
            }
            let row = state.agents.get_mut(*name).ok_or_else(|| CliError::Msg(format!("{WHAT}: {} has no row in state.json", listed([name]))))?;
            match self.client.holder(Arc::new(TokenFile(self.folder.token(name)))).present(None).await {
                Ok(shown) => {
                    row.waiting = false;
                    let waiting = if shown.waiting == 0 { String::new() } else { format!("; messages that wait for it: {}", shown.waiting) };
                    (self.say)(&format!("{}: the relay has its token, good until {}{waiting}", listed([name]), rfc3339_utc(row.exp)));
                }
                Err(failure) if failure.code.is_none() => {
                    kept.push(*name);
                    silent = Some(failure);
                }
                // The switch, a limit, a newer relay: whatever it is, it is not the token.
                Err(failure) if !failure.is_token() => {
                    (self.say)(&format!("{}: not taken now: {failure}", listed([name])));
                    kept.push(*name);
                }
                Err(failure) => {
                    // The same token would be refused again: the next run signs another one.
                    row.waiting = false;
                    let release = if failure.code == Some(Code::TokenRevoked) { format!("; if you revoked this name: ai-env messenger release {name}, then ai-env messenger tokens --only {name}") } else { String::new() };
                    (self.say)(&format!("{}: refused: {failure}{release}", listed([name])));
                    refused.push(*name);
                }
            }
        }
        state.save(self.folder)?;
        let mut why = Vec::new();
        if !kept.is_empty() {
            let silent = silent.map_or(String::new(), |failure| format!(" ({failure})"));
            why.push(format!("the relay has not seen the token of {}{silent}. It is kept here: run ai-env messenger tokens again, which within a day of the signature needs no new one", listed(&kept)));
        }
        if !refused.is_empty() {
            why.push(format!("the relay refused the token of {}", listed(&refused)));
        }
        if why.is_empty() { Ok(()) } else { Err(CliError::Msg(format!("{WHAT}: {}", why.join("; ")))) }
    }
}

fn counted(n: usize) -> String {
    format!("{n} messenger token{}", if n == 1 { "" } else { "s" })
}

/// The dialog's text, at most [`REASON_MAX`] characters: as many names as fit.
fn reason(claims: &[&Claims]) -> String {
    let head = format!("sign {} for 7 days: ", counted(claims.len()));
    let names: Vec<&str> = claims.iter().map(|c| c.sub.as_str()).collect();
    (0..=names.len())
        .rev()
        .map(|shown| if shown == names.len() { format!("{head}{}", names.join(", ")) } else { format!("{head}{} and {} more", names[..shown].join(", "), names.len() - shown) })
        .find(|text| text.len() <= REASON_MAX)
        .unwrap_or(head)
}

#[cfg(test)]
mod tests {
    use super::super::stand_in::server::{json as answer, refusal, relays_own, relays_own_made_at, Answer, Asked, Server, Shown};
    use super::*;
    use crate::bridge::relay::signer::{SignerError, SignerFault};
    use ai_env_messenger::limits::PER_HOUR_DEFAULT;
    use ai_env_worker::certs::pem;
    use ai_env_worker::mldsa::MlDsa65Key;
    use ai_env_worker::tls::relay_provider;
    use serde_json::json;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    const DAY: u64 = 86_400;

    /// A Mac with its folder, its signing key and a relay.
    struct Mac {
        dir: tempfile::TempDir,
        folder: Folder,
        paths: Paths,
        key: MlDsa65Key,
        relay: Relay,
        server: Server,
        /// What each touch was for, and how much it signed.
        touches: RefCell<Vec<(String, usize)>>,
        asked: RefCell<Vec<String>>,
        said: RefCell<Vec<String>>,
        yes: Cell<bool>,
    }

    /// Takes every token.
    fn takes(_: usize, asked: &Asked) -> Answer {
        match asked.line.as_str() {
            "POST /v1/present" => answer(200, &json!({"name": "x", "now": unix_now(), "exp": 1, "waiting": 0})),
            "GET /v1/messages?state=waiting" => refusal(Code::TokenRefused, "no token"),
            other => panic!("{other}"),
        }
    }

    impl Mac {
        async fn with(answer: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> Mac {
            Mac::and(relays_own(), answer).await
        }

        /// With a relay that shows this certificate.
        async fn and(shown: Shown, answer: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> Mac {
            let dir = tempfile::tempdir().unwrap();
            let server = Server::start(shown, relay_provider(), answer).await;
            let relay = Relay { address: server.address.ip(), port: server.address.port(), relay_id: "ai-env-relay".to_string(), authority: pem("CERTIFICATE", &server.authority) };
            Mac {
                folder: Folder::at(&dir.path().join("messenger")),
                paths: Paths::from_root_and_env(dir.path().join("bridge"), None),
                key: MlDsa65Key::generate().unwrap(),
                relay,
                server,
                touches: RefCell::default(),
                asked: RefCell::default(),
                said: RefCell::default(),
                yes: Cell::new(true),
                dir,
            }
        }

        fn ring(&self) -> RingKey {
            RingKey { iss: "this-mac".to_string(), kid: self.key.public_key().kid(), key: self.key.public_key().clone(), not_after: unix_now() + 300 * DAY, allow: None, restricted: Vec::new() }
        }

        fn sign(&self, reason: &str, inputs: &[String]) -> Answered<Vec<Vec<u8>>> {
            assert!(!self.folder.signed().exists(), "nothing half done is left when the owner is asked for a touch");
            self.touches.borrow_mut().push((reason.to_string(), inputs.len()));
            Ok(inputs.iter().map(|input| self.key.sign(input.as_bytes()).unwrap()).collect())
        }

        async fn run_with(&self, agents: &Agents, only: &[&str], key: RingKey, sign: Sign<'_>) -> Result<()> {
            self.said.borrow_mut().clear();
            let only: Vec<String> = only.iter().map(ToString::to_string).collect();
            let run = Run {
                client: Client::quick(&self.relay, Arc::new(TokenFile(self.folder.token("nobody")))),
                paths: &self.paths,
                folder: &self.folder,
                agents,
                only: &only,
                relay: self.relay.clone(),
                key,
                sign,
                ask: &|question| {
                    self.asked.borrow_mut().push(question.to_string());
                    Ok(self.yes.get())
                },
                show: &|line| self.said.borrow_mut().push(line.to_string()),
                say: &|line| self.said.borrow_mut().push(line.to_string()),
            };
            run.go().await
        }

        async fn run(&self, agents: &Agents) -> Result<()> {
            self.run_with(agents, &[], self.ring(), &|reason, inputs| self.sign(reason, inputs)).await
        }

        fn said(&self) -> String {
            self.said.borrow().join("\n")
        }

        fn touched(&self) -> usize {
            self.touches.borrow().len()
        }

        fn state(&self) -> State {
            State::load(&self.folder).unwrap()
        }

        fn token(&self, name: &str) -> String {
            std::fs::read_to_string(self.folder.token(name)).unwrap().trim_end().to_string()
        }

        /// The claims of the token in the file of `name`, as the relay reads them.
        fn claims(&self, name: &str) -> Claims {
            token::verify(&self.token(name), &[self.ring()], &Revoked::default(), "ai-env-relay", unix_now()).unwrap().claims
        }

        /// The tokens that the relay was shown, the newest last.
        fn shown(&self) -> Vec<String> {
            let presents = self.server.asked().into_iter().filter(|a| a.line == "POST /v1/present");
            presents.map(|a| a.header("authorization").unwrap().strip_prefix("Bearer ").unwrap().to_string()).collect()
        }

        /// A token of `name`, signed at `iat`, that is in its file and still to be shown.
        fn signed_at(&self, name: &str, agent: &Agent, iat: u64) -> Fresh {
            let claims = Claims { iss: "this-mac".to_string(), sub: name.to_string(), aud: token::audience("ai-env-relay"), iat, exp: iat + TOKEN_TTL_S, ttl: TOKEN_TTL_S, jti: uuid::Uuid::now_v7().to_string(), per_hour: agent.per_hour, to: agent.to.clone() };
            let input = token::signing_input(&self.key.public_key().kid(), &claims).unwrap();
            let token = token::assemble(&input, &self.key.sign(input.as_bytes()).unwrap());
            Fresh { token, row: Signed { iat, exp: claims.exp, jti: claims.jti, kid: self.key.public_key().kid(), to: claims.to, per_hour: claims.per_hour, waiting: true, revoked: false } }
        }

        fn put(&self, name: &str, agent: &Agent, iat: u64, waiting: bool) {
            let _held = self.folder.hold().unwrap();
            let Fresh { token, mut row } = self.signed_at(name, agent, iat);
            self.folder.write(&self.folder.token(name), &token).unwrap();
            let mut state = self.state();
            row.waiting = waiting;
            state.agents.insert(name.to_string(), row);
            state.save(&self.folder).unwrap();
        }
    }

    fn agent(to: &[&str], per_hour: u32) -> Agent {
        Agent { to: to.iter().map(ToString::to_string).collect(), per_hour }
    }

    fn agents(some: &[(&str, &[&str])]) -> Agents {
        Agents(some.iter().map(|(name, to)| (name.to_string(), agent(to, PER_HOUR_DEFAULT))).collect())
    }

    fn two() -> Agents {
        agents(&[("lead", &["vm-1"]), ("vm-1", &["lead"])])
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// The way is this Mac's own tunnel, whatever the state has of public addresses; before the new relay there is none.
    #[test]
    fn the_messenger_goes_through_the_tunnel_once_the_new_relay_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_root_and_env(dir.path().join("bridge"), None);
        let mut cfg = BridgeConfig::default();
        cfg.relay.relay_id = "this-relay".to_string();
        let state = |entrances: Option<&str>, bastion: Option<&str>| InfraState { relay_public_ip: Some("192.0.2.10".to_string()), relay_entrances: entrances.map(str::to_string), bastion_ipv4: bastion.map(str::to_string), ..InfraState::default() };
        let refused = |state: InfraState| relay_of(&paths, &cfg, &state).unwrap_err().to_string();
        for before in [None, Some("public")] {
            let why = refused(state(before, Some("192.0.2.1")));
            assert!(why.contains("the messenger needs the new relay") && why.contains("make infra-status WRITE=1"), "{why}");
        }
        assert!(refused(state(Some("done"), None)).contains("only MicroVMs reach the relay"));
        // Its authority is asked for only then.
        assert!(refused(state(Some("both"), Some("192.0.2.1"))).contains("ai-env relay tls init"));
        std::fs::create_dir_all(dir.path().join("bridge/state")).unwrap();
        std::fs::write(dir.path().join("bridge/state/relay-ca.der"), [0x30, 1, 2]).unwrap();
        for entrances in ["both", "moved", "private", "done"] {
            let relay = relay_of(&paths, &cfg, &state(Some(entrances), Some("192.0.2.1"))).unwrap();
            assert_eq!(relay, Relay { address: Ipv4Addr::LOCALHOST.into(), port: way::PORT, relay_id: "this-relay".to_string(), authority: pem("CERTIFICATE", &[0x30, 1, 2]) });
        }
    }

    #[tokio::test]
    async fn one_touch_signs_every_token_and_each_is_kept_and_shown() {
        let mac = Mac::with(takes).await;
        let before = unix_now();
        mac.run(&two()).await.unwrap();
        assert_eq!(*mac.touches.borrow(), [("sign 2 messenger tokens for 7 days: lead, vm-1".to_string(), 2)]);
        assert_eq!(*mac.asked.borrow(), ["Sign 2 messenger tokens?"]);
        for (name, to) in [("lead", "vm-1"), ("vm-1", "lead")] {
            let claims = mac.claims(name);
            assert_eq!((claims.sub.as_str(), claims.to.as_slice(), claims.aud.as_str(), claims.per_hour), (name, &[to.to_string()][..], "ai-env-relay/messenger", 60));
            assert!((before..=unix_now()).contains(&claims.iat) && claims.exp == claims.iat + 7 * DAY);
            let row = &mac.state().agents[name];
            assert_eq!((row.iat, row.exp, &row.jti, &row.to, row.waiting), (claims.iat, claims.exp, &claims.jti, &claims.to, false));
        }
        assert_eq!(mac.shown(), [mac.token("lead"), mac.token("vm-1")]);
        // Private, and nothing between two places any more.
        let root = mac.dir.path().join("messenger");
        assert_eq!((mode(&root), mode(&root.join("tokens"))), (0o700, 0o700));
        for file in [mac.folder.token("lead"), mac.folder.state(), mac.folder.relay()] {
            assert_eq!(mode(&file), 0o600, "{}", file.display());
        }
        assert!(!mac.folder.signed().exists());
        // An agent's program needs nothing but this folder.
        assert_eq!(serde_json::from_str::<Relay>(&std::fs::read_to_string(mac.folder.relay()).unwrap()).unwrap(), mac.relay);
        assert!(mac.folder.client("lead").unwrap().present(None).await.is_ok());
        // No token anywhere else.
        let audit = std::fs::read_to_string(mac.paths.audit()).unwrap();
        assert!(audit.lines().count() == 2 && audit.contains(&mac.claims("lead").jti));
        let state = std::fs::read_to_string(mac.folder.state()).unwrap();
        for name in ["lead", "vm-1"] {
            let token = mac.token(name);
            for part in token.split('.') {
                assert!(!audit.contains(part) && !state.contains(part) && !mac.said().contains(part) && !mac.asked.borrow().join("").contains(part));
            }
        }
    }

    #[tokio::test]
    async fn what_a_run_changes_is_shown_whole_before_the_question() {
        let mac = Mac::with(takes).await;
        let now = unix_now();
        mac.put("alone", &agent(&["lead"], 60), now - 5 * DAY, false);
        mac.put("ended", &agent(&["lead"], 60), now - 8 * DAY, false);
        mac.put("lead", &agent(&["vm-1", "vm-2"], 60), now - DAY, false);
        mac.put("same", &agent(&["lead"], 60), now - DAY, false);
        mac.put("shy", &agent(&["lead"], 60), now - 60, true);
        mac.put("vm-1", &agent(&["lead"], 60), now - DAY, false);
        let alone = mac.state().agents["alone"].exp;
        let mut wanted = agents(&[("lead", &["same", "vm-1", "vm-3"]), ("same", &["lead"]), ("shy", &["lead"]), ("vm-1", &["lead"]), ("vm-3", &["lead"])]);
        wanted.0.get_mut("vm-1").unwrap().per_hour = 120;
        mac.yes.set(false);
        let before = (mac.state(), mac.token("lead"));
        assert!(matches!(mac.run(&wanted).await.unwrap_err(), CliError::Cancelled));
        let shown = [
            "changed: `lead` may now write to `same`, `vm-3` too; may no longer write to `vm-2`".to_string(),
            "changed: `vm-1` gets 120 messages an hour to each name instead of 60".to_string(),
            "new:     `vm-3` may write to `lead` (60 messages an hour to each)".to_string(),
            format!("removed: `alone` is not in agents.toml any more: it gets no new token; its last token runs until {} unless you end it: ai-env messenger revoke alone", rfc3339_utc(alone)),
            "removed: `ended` is not in agents.toml any more: it gets no new token; its last token has ended".to_string(),
            "renewed: `same`: the same rights as before".to_string(),
            "kept:    `shy`: signed before, but the relay has not seen it yet; it needs no new signature".to_string(),
        ];
        assert_eq!(mac.said.borrow()[..7], shown);
        assert_eq!(mac.said.borrow()[7..], ["Nothing was signed and nothing was changed."]);
        assert_eq!(*mac.asked.borrow(), ["Sign 4 messenger tokens?"]);
        assert!(mac.touched() == 0 && mac.shown().is_empty() && mac.folder.token("alone").exists());
        assert_eq!((mac.state(), mac.token("lead")), before);

        mac.yes.set(true);
        mac.run(&wanted).await.unwrap();
        assert_eq!(mac.touches.borrow()[0].1, 4);
        assert_eq!(mac.shown().len(), 5);
        assert!(!mac.folder.token("alone").exists() && !mac.folder.token("ended").exists());
        // The row of a token that still runs stays, so that the name's next one is newer.
        assert_eq!(mac.state().agents.keys().collect::<Vec<_>>(), ["alone", "lead", "same", "shy", "vm-1", "vm-3"]);
    }

    #[tokio::test]
    async fn a_name_without_a_table_is_a_warning() {
        let mac = Mac::with(takes).await;
        mac.run(&agents(&[("lead", &["ghost"]), ("vm-1", &["ghost", "lead"])])).await.unwrap();
        assert!(mac.said().contains("warning: `lead`, `vm-1` may write to `ghost`, which has no table in agents.toml"), "{}", mac.said());
    }

    #[tokio::test]
    async fn a_new_token_is_never_older_than_the_last_one() {
        let mac = Mac::with(takes).await;
        let ahead = unix_now() + 30;
        mac.put("lead", &agent(&["vm-1"], 60), ahead, false);
        mac.run(&two()).await.unwrap();
        assert_eq!(mac.state().agents["lead"].iat, ahead + 1);
        // Two runs in one second.
        let first = mac.claims("vm-1").iat;
        mac.run(&two()).await.unwrap();
        assert!(mac.claims("vm-1").iat > first && mac.state().agents["lead"].iat == ahead + 2);
        // A name that was away and came back.
        mac.run(&agents(&[("vm-1", &["lead"])])).await.unwrap();
        mac.run(&two()).await.unwrap();
        assert_eq!(mac.state().agents["lead"].iat, ahead + 3);
    }

    /// Signed with a clock that was an hour ahead, while the relay did not answer. Now the clock is right.
    #[tokio::test]
    async fn a_token_of_a_clock_that_was_ahead_does_not_lock_the_command() {
        let (hour, lead) = (3_600, agent(&["vm-1"], 60));
        let mac = Mac::with(takes).await;
        mac.put("lead", &lead, unix_now() + hour, true);
        mac.run(&two()).await.unwrap();
        assert!(mac.state().agents["lead"].iat <= unix_now() && mac.touched() == 1);
        assert_eq!(mac.shown(), [mac.token("lead"), mac.token("vm-1")]);
        // Revoked since: the entry in the table has the wrong time too, and no touch changes that.
        let mac = Mac::with(takes).await;
        let ahead = unix_now() + hour;
        mac.put("lead", &lead, ahead, false);
        let failure = mac.run(&two()).await.unwrap_err().to_string();
        assert!(failure.contains(&format!("the relay takes no token of this name before {}", rfc3339_utc(ahead))) && failure.contains("another name in agents.toml"), "{failure}");
        assert!(mac.touched() == 0 && mac.asked.borrow().is_empty() && mac.state().agents["lead"].iat == ahead);
        // The others are done without it.
        mac.run_with(&two(), &["vm-1"], mac.ring(), &|reason, inputs| mac.sign(reason, inputs)).await.unwrap();
        // While the relay does not answer, it may as well be the present clock that is wrong.
        let mac = Mac::with(|_, _| Answer::Raw(Vec::new())).await;
        mac.put("lead", &lead, ahead, true);
        let failure = mac.run(&two()).await.unwrap_err().to_string();
        assert!(failure.contains("later than this Mac's clock") && failure.contains("run this again when the relay answers"), "{failure}");
        assert!(mac.touched() == 0 && mac.asked.borrow().is_empty() && mac.state().agents["lead"].iat == ahead);
    }

    #[tokio::test]
    async fn two_clocks_too_far_apart_stop_the_run_before_the_question() {
        for (apart, good) in [(-300i64, false), (-70, false), (-40, true), (40, true), (70, false)] {
            let mac = Mac::with(move |at, asked| match takes(at, asked) {
                Answer::Whole(status, _, body) => Answer::Whole(status, vec![("ai-env-msg", "1".to_string()), ("date", super::super::stand_in::server::date(unix_now().saturating_add_signed(apart)))], body),
                other => other,
            })
            .await;
            let ran = mac.run(&two()).await;
            assert_eq!((ran.is_ok(), mac.touched(), mac.asked.borrow().len()), (good, usize::from(good), usize::from(good)), "{apart}");
            if !good {
                assert!(ran.unwrap_err().to_string().contains("set the clock first") && !mac.folder.state().exists());
                // Nor is a good token shown, which the relay would refuse: it stays for the next run.
                mac.put("lead", &agent(&["vm-1"], 60), unix_now(), true);
                assert!(mac.run(&agents(&[("lead", &["vm-1"])])).await.is_err());
                assert!(mac.shown().is_empty() && mac.state().agents["lead"].waiting);
            }
        }
    }

    /// The relay is reached, and its certificate shows that one of the two clocks is wrong.
    #[tokio::test]
    async fn a_certificate_outside_its_dates_stops_the_run_before_the_question() {
        for made in [unix_now() + 2 * DAY, unix_now() - 398 * DAY] {
            let mac = Mac::and(relays_own_made_at(made), takes).await;
            let failure = mac.run(&two()).await.unwrap_err().to_string();
            assert!(failure.contains("the relay's certificate is not good at the time") && failure.contains("set it first") && failure.contains("ai-env relay tls rotate"), "{failure}");
            assert!(mac.touched() == 0 && mac.asked.borrow().is_empty() && !mac.folder.state().exists());
        }
    }

    #[tokio::test]
    async fn a_relay_that_does_not_answer_gets_the_same_tokens_later_without_a_touch() {
        let silent = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mac = Mac::with({ let silent = silent.clone(); move |at, asked| if silent.load(std::sync::atomic::Ordering::SeqCst) { Answer::Raw(Vec::new()) } else { takes(at, asked) } }).await;
        let failure = mac.run(&two()).await.unwrap_err();
        assert_eq!(failure.exit_code(), 1);
        let text = failure.to_string();
        assert!(text.contains("the relay has not seen the token of `lead`, `vm-1` (no answer from the relay: ") && text.contains("run ai-env messenger tokens again"), "{text}");
        assert!(mac.said().contains("The relay cannot be reached now"), "{}", mac.said());
        assert!(mac.shown().is_empty(), "a relay that was silent a moment ago is not asked again");
        assert!(mac.state().agents.values().all(|row| row.waiting));
        let tokens = [mac.token("lead"), mac.token("vm-1")];
        // Still silent, then back.
        assert!(mac.run(&two()).await.is_err());
        silent.store(false, std::sync::atomic::Ordering::SeqCst);
        let shown = mac.shown().len();
        mac.run(&two()).await.unwrap();
        assert_eq!(mac.shown()[shown..], tokens);
        assert!(mac.touched() == 1 && mac.asked.borrow().len() == 1, "nothing to sign is nothing to ask");
        assert!(mac.state().agents.values().all(|row| !row.waiting));
        // From here on a run renews.
        mac.run(&two()).await.unwrap();
        assert!(mac.touched() == 2 && mac.token("lead") != tokens[0]);
    }

    #[tokio::test]
    async fn a_waiting_token_is_signed_anew_when_it_is_old_or_says_something_else() {
        let now = unix_now();
        let lead = agent(&["vm-1"], 60);
        type Change = fn(&Mac);
        let cases: Vec<(&str, u64, Agent, Change, bool)> = vec![
            ("good", now - DAY / 2, lead.clone(), |_| {}, true),
            ("older than a day", now - DAY - 60, lead.clone(), |_| {}, false),
            ("other names", now - 60, agent(&["vm-2"], 60), |_| {}, false),
            ("another limit", now - 60, agent(&["vm-1"], 61), |_| {}, false),
            ("its file is gone", now - 60, lead.clone(), |mac| std::fs::remove_file(mac.folder.token("lead")).unwrap(), false),
            ("its file is damaged", now - 60, lead.clone(), |mac| std::fs::write(mac.folder.token("lead"), mac.token("lead").replace('.', "x")).unwrap(), false),
            ("its file holds an older one", now - 60, lead.clone(), |mac| std::fs::write(mac.folder.token("lead"), mac.signed_at("lead", &agent(&["vm-1"], 60), unix_now() - 90).token).unwrap(), false),
        ];
        for (what, iat, before, change, kept) in cases {
            let mac = Mac::with(takes).await;
            mac.put("lead", &before, iat, true);
            change(&mac);
            mac.run(&agents(&[("lead", &["vm-1"])])).await.unwrap();
            assert_eq!(mac.touched() == 0, kept, "{what}");
            assert_eq!(mac.shown(), [mac.token("lead")], "{what}");
            assert!(mac.claims("lead").to == ["vm-1"] && mac.claims("lead").per_hour == 60, "{what}");
        }
        // Of another key than the present one.
        let mac = Mac::with(takes).await;
        mac.put("lead", &lead, now - 60, true);
        let other = MlDsa65Key::generate().unwrap();
        let ring = RingKey { kid: other.public_key().kid(), key: other.public_key().clone(), ..mac.ring() };
        mac.run_with(&agents(&[("lead", &["vm-1"])]), &[], ring, &|_, inputs| Ok(inputs.iter().map(|i| other.sign(i.as_bytes()).unwrap()).collect())).await.unwrap();
        assert_eq!(mac.state().agents["lead"].kid, other.public_key().kid());
    }

    #[tokio::test]
    async fn a_run_that_was_cut_after_the_touch_is_finished_without_a_second_one() {
        let wanted = two();
        for cut in 0..5 {
            let mac = Mac::with(takes).await;
            mac.put("lead", &wanted.0["lead"], unix_now() - DAY, false);
            // The last step before the crash: 0 signed.json, 1 and 2 the token files, 3 state.json, 4 signed.json gone.
            let fresh: BTreeMap<String, Fresh> = wanted.0.iter().map(|(name, agent)| (name.clone(), mac.signed_at(name, agent, unix_now()))).collect();
            let tokens: Vec<String> = fresh.values().map(|f| f.token.clone()).collect();
            mac.folder.write(&mac.folder.signed(), &json(&fresh).unwrap()).unwrap();
            for (name, one) in fresh.iter().take(cut) {
                mac.folder.write(&mac.folder.token(name), &one.token).unwrap();
            }
            if cut >= 3 {
                let mut state = mac.state();
                state.agents.extend(fresh.into_iter().map(|(name, one)| (name, one.row)));
                state.save(&mac.folder).unwrap();
            }
            if cut == 4 {
                std::fs::remove_file(mac.folder.signed()).unwrap();
            }
            mac.run(&wanted).await.unwrap();
            assert_eq!((mac.touched(), mac.shown()), (0, tokens), "{cut}");
            assert!(!mac.folder.signed().exists() && mac.state().agents.values().all(|row| !row.waiting), "{cut}");
        }
    }

    /// Whatever step fails, a signed token is in `signed.json` or in its file with its row, and never named by a row alone.
    #[test]
    fn signed_tokens_reach_their_places_in_an_order_that_loses_none() {
        // The next write of `path` fails: a folder is where its new content would go first.
        let block = |path: &Path| path.with_file_name(format!(".{}.{}.tmp", path.file_name().unwrap().to_str().unwrap(), std::process::id()));
        let dir = tempfile::tempdir().unwrap();
        let folder = Folder::at(dir.path());
        let _held = folder.hold().unwrap();
        let row = Signed { iat: 5, exp: 6, jti: "j".to_string(), kid: "k".to_string(), to: vec!["x".to_string()], per_hour: 60, waiting: true, revoked: false };
        let fresh: BTreeMap<&str, Fresh> = ["lead", "vm-1"].map(|name| (name, Fresh { token: crate::temp_values::random_alnum(40), row: row.clone() })).into();
        folder.write(&folder.signed(), &json(&fresh).unwrap()).unwrap();
        // The second token, then the state.
        for (path, tokens) in [(folder.token("vm-1"), 1), (folder.state(), 2)] {
            std::fs::create_dir(block(&path)).unwrap();
            settle(&folder).unwrap_err();
            assert_eq!(std::fs::read_dir(dir.path().join("tokens")).unwrap().filter(|f| f.as_ref().unwrap().path().is_file()).count(), tokens, "{}", path.display());
            assert!(folder.signed().exists() && !folder.state().exists(), "{}", path.display());
            std::fs::remove_dir(block(&path)).unwrap();
        }
        assert_eq!(settle(&folder).unwrap().agents.len(), 2);
        assert!(!folder.signed().exists() && State::load(&folder).unwrap().agents["lead"] == row);
        for (name, one) in &fresh {
            assert_eq!(std::fs::read_to_string(folder.token(name)).unwrap(), format!("{}\n", one.token));
        }
    }

    #[tokio::test]
    async fn a_touch_that_was_not_given_changes_nothing() {
        for (fault, code) in [(SignerFault::Cancelled, 3), (SignerFault::Timeout, 3), (SignerFault::Unavailable, 5), (SignerFault::KeyInvalid, 1)] {
            let mac = Mac::with(takes).await;
            mac.put("lead", &agent(&["vm-1"], 60), unix_now() - DAY, false);
            let before = (mac.state(), mac.token("lead"));
            let failure = mac.run_with(&two(), &[], mac.ring(), &|_, _| Err(SignerError { fault, message: "no".to_string() })).await.unwrap_err();
            assert_eq!(failure.exit_code(), code);
            assert_eq!((mac.state(), mac.token("lead")), before);
            assert!(!mac.folder.signed().exists() && !mac.folder.token("vm-1").exists() && mac.shown().is_empty());
            let audit = std::fs::read_to_string(mac.paths.audit()).unwrap();
            assert_eq!(audit.matches(&format!("outcome={}", fault.outcome())).count() + audit.matches(&format!("\"outcome\":\"{}\"", fault.outcome())).count(), 2, "{audit}");
        }
    }

    #[tokio::test]
    async fn a_signature_that_the_relay_would_refuse_is_not_kept() {
        let mac = Mac::with(takes).await;
        let other = MlDsa65Key::generate().unwrap();
        let failure = mac.run_with(&two(), &[], mac.ring(), &|_, inputs| Ok(inputs.iter().map(|i| other.sign(i.as_bytes()).unwrap()).collect())).await.unwrap_err().to_string();
        assert!(failure.contains("nothing was kept"), "{failure}");
        assert!(!mac.folder.signed().exists() && !mac.folder.state().exists() && mac.shown().is_empty());
    }

    #[tokio::test]
    async fn a_key_that_ends_before_the_tokens_signs_none() {
        let mac = Mac::with(takes).await;
        let ring = RingKey { not_after: unix_now() + 6 * DAY, ..mac.ring() };
        let failure = mac.run_with(&two(), &[], ring, &|reason, inputs| mac.sign(reason, inputs)).await.unwrap_err().to_string();
        assert!(failure.contains("the published key ends") && mac.touched() == 0, "{failure}");
    }

    #[tokio::test]
    async fn only_the_named_agents_are_done() {
        let mac = Mac::with(takes).await;
        mac.put("gone", &agent(&["lead"], 60), unix_now() - DAY, false);
        mac.run_with(&two(), &["vm-1"], mac.ring(), &|reason, inputs| mac.sign(reason, inputs)).await.unwrap();
        assert_eq!(*mac.touches.borrow(), [("sign 1 messenger token for 7 days: vm-1".to_string(), 1)]);
        assert!(!mac.said().contains("removed:") && mac.folder.token("gone").exists() && !mac.folder.token("lead").exists());
        for (name, code) in [("ghost", 2), ("../x", 2)] {
            assert_eq!(mac.run_with(&two(), &[name], mac.ring(), &|reason, inputs| mac.sign(reason, inputs)).await.unwrap_err().exit_code(), code);
        }
        assert_eq!(mac.touched(), 1);
    }

    #[tokio::test]
    async fn only_a_refusal_of_the_token_has_it_signed_anew() {
        // `bad_request` is how a newer relay says that this ai-env is too old, `unknown` a code that only it knows.
        for (code, waits) in [(Code::Off, true), (Code::StoreFault, true), (Code::BadRequest, true), (Code::Unknown, true), (Code::TokenRevoked, false), (Code::TokenReplaced, false)] {
            let mac = Mac::with(move |at, asked| if asked.line == "POST /v1/present" { refusal(code, "not now") } else { takes(at, asked) }).await;
            let failure = mac.run(&agents(&[("lead", &["vm-1"])])).await.unwrap_err();
            assert_eq!(failure.exit_code(), 1);
            assert_eq!(mac.state().agents["lead"].waiting, waits, "{code:?}");
            assert_eq!(failure.to_string().contains("refused the token of `lead`"), !waits, "{failure}");
            assert_eq!(mac.said().contains("ai-env messenger release lead"), code == Code::TokenRevoked, "{}", mac.said());
            mac.run(&agents(&[("lead", &["vm-1"])])).await.unwrap_err();
            assert_eq!(mac.touched(), if waits { 1 } else { 2 }, "{code:?}");
        }
    }

    #[tokio::test]
    async fn one_touch_is_for_32_tokens_at_most_and_its_text_fits_the_dialog() {
        let mac = Mac::with(takes).await;
        let names: Vec<String> = (0..33).map(|i| format!("agent-with-a-long-name{i:02}")).collect();
        let many = |n: usize| Agents(names[..n].iter().map(|name| (name.clone(), agent(&["lead"], 60))).collect());
        mac.run(&many(32)).await.unwrap();
        assert_eq!(mac.touches.borrow().iter().map(|t| t.1).collect::<Vec<_>>(), [32]);
        mac.run(&many(33)).await.unwrap();
        assert_eq!(mac.touches.borrow().iter().map(|t| t.1).collect::<Vec<_>>(), [32, 32, 1]);
        let text = mac.touches.borrow()[0].0.clone();
        assert!(text.len() <= REASON_MAX && text.starts_with(&format!("sign {} for 7 days: {}, {}, ", counted(32), names[0], names[1])) && text.ends_with(" more"), "{text}");
        assert_eq!(mac.shown().len(), 65);
    }

    #[tokio::test]
    async fn one_command_works_at_a_time() {
        let mac = Mac::with(takes).await;
        let held = mac.folder.hold().unwrap();
        let failure = mac.run(&two()).await.unwrap_err().to_string();
        assert!(failure.contains("another ai-env messenger command runs now") && mac.touched() == 0, "{failure}");
        drop(held);
        mac.run(&two()).await.unwrap();
    }

    #[test]
    fn a_state_that_this_program_does_not_know_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let folder = Folder::at(dir.path());
        for text in ["", "{", "{\"v\":2,\"agents\":{}}", "{\"v\":1,\"agents\":{},\"more\":1}"] {
            std::fs::write(folder.state(), text).unwrap();
            let failure = settle(&folder).unwrap_err().to_string();
            assert!(failure.contains("state.json"), "{failure}");
            assert_eq!(std::fs::read_to_string(folder.state()).unwrap(), text);
        }
    }
}
