//! An agent's name: 1 to 24 lower-case letters, digits and single hyphens, a letter first and no hyphen last.

/// The longest name.
pub const NAME_MAX: usize = 24;

/// Words that a command or a chat line uses for something else.
pub const RESERVED: [&str; 4] = ["off", "on", "owner", "relay"];

/// The rule, for an error text.
pub const NAME_RULE: &str = "1 to 24 lower-case letters, digits and single hyphens, a letter first, no hyphen last, and none of: off, on, owner, relay";

/// Whether `s` is an agent's name.
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    let shape = b.first().is_some_and(u8::is_ascii_lowercase)
        && b.len() <= NAME_MAX
        && b.last() != Some(&b'-')
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !s.contains("--");
    shape && !RESERVED.contains(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_have_one_grammar() {
        let longest = "a".repeat(NAME_MAX);
        for good in ["a", "lead", "vm-1", "gemini-1", "server-1-b", "x9", longest.as_str()] {
            assert!(valid_name(good), "{good}");
        }
        let long = "a".repeat(NAME_MAX + 1);
        for bad in ["", "-a", "a-", "a--b", "1a", "Lead", "vm_1", "vm 1", "vm#1", "vm/1", "vm.1", "väm", "a\n", "off", "on", "owner", "relay", long.as_str()] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }
}
