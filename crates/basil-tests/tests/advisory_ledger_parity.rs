// SPDX-FileCopyrightText: 2026 OpenBasil Contributors
//
// SPDX-License-Identifier: Apache-2.0

//! Parity of the two accepted-advisory ledgers.
//!
//! `deny.toml` (`cargo deny`) and `.cargo/audit.toml` (`cargo audit`) each
//! carry an `[advisories] ignore` list. The two are kept in step by hand and
//! have drifted in both directions before: an id added to `deny.toml` only
//! turned the audit gate red, and ids dropped from `deny.toml` stayed ignored
//! by `cargo audit`. This test fails when the two id sets differ, and when a
//! `deny.toml` entry carries no reason naming its tracking ticket.
//!
//! The parser is deliberately small and strict: it reads only the
//! `[advisories] ignore = [ ... ]` array, one entry per line, and rejects any
//! line it does not recognise rather than skipping it.

#![allow(clippy::panic, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

/// One entry of an `[advisories] ignore` list.
#[derive(Debug, PartialEq, Eq)]
struct LedgerEntry {
    id: String,
    reason: Option<String>,
}

fn workspace_file(relative: &str) -> (String, String) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    (relative.to_owned(), text)
}

/// The value of the first `"..."` literal at or after `start` in `line`.
fn string_literal(line: &str, start: usize) -> Option<String> {
    let rest = line.get(start..)?;
    let open = rest.find('"')?;
    let body = rest.get(open + 1..)?;
    let close = body.find('"')?;
    body.get(..close).map(str::to_owned)
}

fn keyed_value(line: &str, key: &str) -> Option<String> {
    let needle = format!("{key} = ");
    let at = line.find(&needle)?;
    string_literal(line, at + needle.len())
}

/// Parse the `[advisories] ignore` array of `text`; `name` labels panics.
fn ignore_entries(name: &str, text: &str) -> Vec<LedgerEntry> {
    let mut in_advisories = false;
    let mut in_ignore = false;
    let mut seen_ignore = false;
    let mut entries = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let lineno = index + 1;
        if in_ignore {
            if line == "]" {
                in_ignore = false;
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let entry = if line.starts_with('{') {
                let id = keyed_value(line, "id")
                    .unwrap_or_else(|| panic!("{name}:{lineno}: inline table without `id`"));
                LedgerEntry {
                    id,
                    reason: keyed_value(line, "reason"),
                }
            } else if line.starts_with('"') {
                let id = string_literal(line, 0)
                    .unwrap_or_else(|| panic!("{name}:{lineno}: unterminated string"));
                LedgerEntry { id, reason: None }
            } else {
                panic!("{name}:{lineno}: unrecognised ignore entry `{line}`");
            };
            assert!(
                is_advisory_id(&entry.id),
                "{name}:{lineno}: `{}` is not a RUSTSEC-YYYY-NNNN id",
                entry.id
            );
            entries.push(entry);
            continue;
        }
        if line.starts_with('[') {
            in_advisories = line == "[advisories]";
            continue;
        }
        if in_advisories && line.starts_with("ignore") {
            let (_, value) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("{name}:{lineno}: `ignore` without `=`"));
            let value = value.trim();
            assert!(!seen_ignore, "{name}:{lineno}: second `ignore` key");
            seen_ignore = true;
            match value {
                "[]" => {}
                "[" => in_ignore = true,
                _ => panic!("{name}:{lineno}: write `ignore` as one entry per line"),
            }
        }
    }
    assert!(!in_ignore, "{name}: unterminated `ignore` array");
    assert!(seen_ignore, "{name}: no `[advisories] ignore` key");
    entries
}

fn is_advisory_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("RUSTSEC-") else {
        return false;
    };
    let mut parts = rest.split('-');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(year), Some(serial), None)
            if year.len() == 4
                && serial.len() == 4
                && year.bytes().chain(serial.bytes()).all(|b| b.is_ascii_digit())
    )
}

fn id_set(name: &str, entries: &[LedgerEntry]) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for entry in entries {
        assert!(
            ids.insert(entry.id.clone()),
            "{name}: `{}` listed twice",
            entry.id
        );
    }
    ids
}

/// The differences between the two ledgers, empty when they agree.
fn parity_errors(deny: &[LedgerEntry], audit: &[LedgerEntry]) -> Vec<String> {
    let deny_ids = id_set("deny.toml", deny);
    let audit_ids = id_set(".cargo/audit.toml", audit);
    let mut errors: Vec<String> = deny_ids
        .difference(&audit_ids)
        .map(|id| format!("{id} is ignored in deny.toml but not in .cargo/audit.toml"))
        .chain(
            audit_ids
                .difference(&deny_ids)
                .map(|id| format!("{id} is ignored in .cargo/audit.toml but not in deny.toml")),
        )
        .collect();
    for entry in deny {
        let tracked = entry
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("tracked basil-"));
        if !tracked {
            errors.push(format!(
                "deny.toml entry {} needs a reason ending `tracked basil-<id>`",
                entry.id
            ));
        }
    }
    errors
}

#[test]
fn deny_and_audit_ignore_the_same_advisories() {
    let (deny_name, deny_text) = workspace_file("deny.toml");
    let (audit_name, audit_text) = workspace_file(".cargo/audit.toml");
    let deny = ignore_entries(&deny_name, &deny_text);
    let audit = ignore_entries(&audit_name, &audit_text);
    let errors = parity_errors(&deny, &audit);
    assert!(
        errors.is_empty(),
        "advisory ledgers disagree:\n{}",
        errors.join("\n")
    );
}

#[test]
fn drift_in_either_direction_is_reported() {
    let deny = ignore_entries(
        "deny",
        "[advisories]\nignore = [\n  # comment \"RUSTSEC-2000-0001\"\n  \
         { id = \"RUSTSEC-2026-0001\", reason = \"why; tracked basil-aaaa\" },\n  \
         { id = \"RUSTSEC-2026-0002\", reason = \"no ticket\" },\n]\n",
    );
    let audit = ignore_entries(
        "audit",
        "[advisories]\nignore = [\n  \"RUSTSEC-2026-0001\",\n  \"RUSTSEC-2026-0003\",\n]\n",
    );
    assert_eq!(
        parity_errors(&deny, &audit),
        vec![
            "RUSTSEC-2026-0002 is ignored in deny.toml but not in .cargo/audit.toml".to_owned(),
            "RUSTSEC-2026-0003 is ignored in .cargo/audit.toml but not in deny.toml".to_owned(),
            "deny.toml entry RUSTSEC-2026-0002 needs a reason ending `tracked basil-<id>`"
                .to_owned(),
        ]
    );
}

#[test]
fn empty_ledgers_agree() {
    let deny = ignore_entries("deny", "[advisories]\nignore = []\n[licenses]\n");
    let audit = ignore_entries("audit", "[advisories]\nignore = [\n]\n");
    assert!(parity_errors(&deny, &audit).is_empty());
}

#[test]
#[should_panic(expected = "unrecognised ignore entry")]
fn unknown_entry_shape_is_rejected() {
    ignore_entries(
        "deny",
        "[advisories]\nignore = [\n  RUSTSEC-2026-0001,\n]\n",
    );
}

#[test]
#[should_panic(expected = "no `[advisories] ignore` key")]
fn missing_ignore_key_is_rejected() {
    ignore_entries("audit", "[advisories]\n[licenses]\nignore = []\n");
}
