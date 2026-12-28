//! `agents.toml`, the owner's file: who may write to whom, and how often.
//!
//! ```toml
//! [agent.lead]
//! to = ["vm-1", "vm-2"]
//!
//! [agent.vm-1]
//! to = ["lead"]
//! per_hour = 120   # messages an hour to each of its names; 60 when it is left out
//! ```
use super::listed;
use crate::bridge::registry::read_regular_file;
use crate::errors::{CliError, Result};
use ai_env_messenger::limits::{PER_HOUR_DEFAULT, PER_HOUR_MAX, TO_MAX};
use ai_env_messenger::names::{valid_name, NAME_RULE};
use std::collections::BTreeMap;
use std::path::Path;

/// What one agent may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    /// The names it may write to, sorted, each once.
    pub to: Vec<String>,
    /// Messages an hour to each of them.
    pub per_hour: u32,
}

/// The whole file, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Agents(pub BTreeMap<String, Agent>);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    #[serde(default)]
    agent: BTreeMap<String, Table>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    to: Vec<String>,
    #[serde(default = "per_hour_default")]
    per_hour: u32,
}

fn per_hour_default() -> u32 {
    PER_HOUR_DEFAULT
}

impl Agents {
    /// Exit 1 when there is no such file, or for its first fault.
    pub fn load(path: &Path) -> Result<Agents> {
        let Some(text) = read_regular_file(path)? else {
            return Err(CliError::Msg(format!("{} not found: write it first, one table for each agent, such as\n\n  [agent.lead]\n  to = [\"vm-1\"]\n\n  [agent.vm-1]\n  to = [\"lead\"]\n", path.display())));
        };
        Agents::parse(&text).map_err(|why| CliError::Msg(format!("{}: {why}", path.display())))
    }

    fn parse(text: &str) -> std::result::Result<Agents, String> {
        let doc: Doc = toml::from_str(text).map_err(|e| e.to_string().trim_end().to_string())?;
        if doc.agent.is_empty() {
            return Err("it names no agent: add a table [agent.NAME] for each".to_string());
        }
        doc.agent.into_iter().map(|(name, table)| table.check(&name).map(|agent| (name.clone(), agent)).map_err(|why| format!("[agent.{name}]: {why}"))).collect::<std::result::Result<_, _>>().map(Agents)
    }

    /// Names in a `to` without a table of their own, each with who may write to it.
    pub fn without_a_table(&self) -> BTreeMap<&str, Vec<&str>> {
        let mut out: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (from, agent) in &self.0 {
            for to in agent.to.iter().filter(|to| !self.0.contains_key(*to)) {
                out.entry(to).or_default().push(from);
            }
        }
        out
    }
}

impl Table {
    fn check(self, name: &str) -> std::result::Result<Agent, String> {
        let Table { mut to, per_hour } = self;
        if !valid_name(name) {
            return Err(format!("this is not an agent's name ({NAME_RULE})"));
        }
        if let Some(bad) = to.iter().find(|to| !valid_name(to)) {
            return Err(format!("{bad:?} in `to` is not an agent's name ({NAME_RULE})"));
        }
        if to.iter().any(|to| to == name) {
            return Err("`to` names the agent itself".to_string());
        }
        to.sort();
        if let Some(twice) = to.windows(2).find(|two| two[0] == two[1]) {
            return Err(format!("`to` names {} twice", listed([&twice[0]])));
        }
        if !(1..=TO_MAX).contains(&to.len()) {
            return Err(format!("`to` has {} names: 1 to {TO_MAX}", to.len()));
        }
        if !(1..=PER_HOUR_MAX).contains(&per_hour) {
            return Err(format!("per_hour = {per_hour}: 1 to {PER_HOUR_MAX}"));
        }
        Ok(Agent { to, per_hour })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_says_who_may_write_to_whom() {
        let agents = Agents::parse("[agent.lead]\nto = [\"vm-2\", \"vm-1\"]\n\n[agent.vm-1]\nto = [\"lead\", \"ghost\"]\nper_hour = 120\n").unwrap();
        let agent = |to: &[&str], per_hour| Agent { to: to.iter().map(ToString::to_string).collect(), per_hour };
        assert_eq!(agents.0, BTreeMap::from([("lead".to_string(), agent(&["vm-1", "vm-2"], PER_HOUR_DEFAULT)), ("vm-1".to_string(), agent(&["ghost", "lead"], 120))]));
        assert_eq!(agents.without_a_table(), BTreeMap::from([("ghost", vec!["vm-1"]), ("vm-2", vec!["lead"])]));
    }

    #[test]
    fn each_fault_of_the_file_is_named() {
        let many = |n: usize| (0..n).map(|i| format!("\"a{i}\"")).collect::<Vec<_>>().join(", ");
        assert!(Agents::parse(&format!("[agent.lead]\nto = [{}]\n", many(TO_MAX))).is_ok());
        assert!(Agents::parse(&format!("[agent.lead]\nto = [\"a\"]\nper_hour = {PER_HOUR_MAX}\n")).is_ok());
        for (text, why) in [
            ("".to_string(), "it names no agent"),
            ("[agent.lead]\nto = [\"a\"]\nperhour = 5\n".to_string(), "unknown field `perhour`"),
            ("[agents.lead]\nto = [\"a\"]\n".to_string(), "unknown field `agents`"),
            ("[agent.lead]\n".to_string(), "missing field `to`"),
            ("[agent.lead]\nto = []\n".to_string(), "[agent.lead]: `to` has 0 names"),
            (format!("[agent.lead]\nto = [{}]\n", many(TO_MAX + 1)), "`to` has 65 names: 1 to 64"),
            ("[agent.Lead]\nto = [\"a\"]\n".to_string(), "[agent.Lead]: this is not an agent's name"),
            ("[agent.on]\nto = [\"a\"]\n".to_string(), "[agent.on]: this is not an agent's name"),
            ("[agent.lead]\nto = [\"../a\"]\n".to_string(), "\"../a\" in `to` is not an agent's name"),
            ("[agent.lead]\nto = [\"lead\"]\n".to_string(), "`to` names the agent itself"),
            ("[agent.lead]\nto = [\"b\", \"a\", \"b\"]\n".to_string(), "`to` names `b` twice"),
            ("[agent.lead]\nto = [\"a\"]\nper_hour = 0\n".to_string(), "per_hour = 0: 1 to 3600"),
            (format!("[agent.lead]\nto = [\"a\"]\nper_hour = {}\n", PER_HOUR_MAX + 1), "per_hour = 3601: 1 to 3600"),
        ] {
            let said = Agents::parse(&text).unwrap_err();
            assert!(said.contains(why), "{text:?}: {said}");
        }
    }
}
