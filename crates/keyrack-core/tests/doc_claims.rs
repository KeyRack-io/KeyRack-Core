// Copyright 2026 KeyRack Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of KeyRack.
//
// KeyRack is free software: you can redistribute it and/or modify it under
// the terms of the GNU Affero General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// KeyRack is distributed in the hope that it will be useful, but WITHOUT ANY
// WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for
// more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with KeyRack. If not, see <https://www.gnu.org/licenses/>.
//
// Alternative commercial licensing is available; contact the Licensor.

//! Executable checks on verification claims made in the documentation.
//!
//! `docs/FORMAL_VERIFICATION.md` tells readers to run named Kani harnesses.
//! A name that does not exist is an unfalsifiable claim: the reader gets an
//! error, not a proof. Reviewing the prose is not a control against that
//! drifting again, so the names are checked mechanically.
//!
//! The same applies to the keyless audit-verification claim: it is true only
//! within two bounds, and the bounds were stated in some docs and omitted in
//! others by the same change. See `keyless_audit_claims_state_their_bounds`.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    // crates/keyrack-core -> crates -> repo root
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("repo root above crates/keyrack-core")
        .to_path_buf()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Harness names the doc instructs the reader to pass to `--harness`.
fn documented_harness_names(doc: &str) -> Vec<String> {
    doc.split("--harness ")
        .skip(1)
        .filter_map(|rest| {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

fn worker_kani_harnesses_exist(root: &Path) {
    let worker = root.join("crates/keyrack-crypto-worker");
    let registry: serde_json::Value =
        serde_json::from_str(&read(&worker.join("verification/kani-harnesses.json")))
            .expect("worker proof registry");
    let proofs = read(&worker.join(registry["proofs"].as_str().expect("proof path")));
    let doc = read(&worker.join("VERIFICATION.md"));
    let registered: std::collections::BTreeSet<_> = registry["harnesses"]
        .as_array()
        .expect("worker harness list")
        .iter()
        .map(|name| name.as_str().expect("harness name"))
        .collect();
    assert!(
        !registered.is_empty(),
        "worker harness registry must not be empty"
    );
    let actual: std::collections::BTreeSet<_> = proofs
        .split("#[kani::proof]")
        .skip(1)
        .map(|part| {
            part.split("fn ")
                .nth(1)
                .expect("proof function")
                .split('(')
                .next()
                .expect("proof name")
                .trim()
        })
        .collect();
    assert_eq!(
        registered, actual,
        "worker proof annotations and registry differ"
    );
    let documented = documented_harness_names(&doc);
    let documented: std::collections::BTreeSet<_> = documented.iter().map(String::as_str).collect();
    assert_eq!(
        registered, documented,
        "worker proof documentation and registry differ"
    );
}

#[test]
fn documented_kani_harnesses_exist() {
    let root = repo_root();
    worker_kani_harnesses_exist(&root);
    let doc = read(&root.join("docs/FORMAL_VERIFICATION.md"));
    let proofs = read(&root.join("crates/keyrack-core/src/kani_proofs.rs"));

    let documented = documented_harness_names(&doc);
    assert!(
        !documented.is_empty(),
        "expected FORMAL_VERIFICATION.md to document at least one --harness invocation"
    );

    for name in documented {
        assert!(
            proofs.contains(&format!("fn {name}(")),
            "docs/FORMAL_VERIFICATION.md tells the reader to run \
             `cargo kani -p keyrack-core --harness {name}`, but no such harness exists in \
             crates/keyrack-core/src/kani_proofs.rs. Either write the harness or correct \
             the document."
        );
    }
}

/// Every harness in the file must also carry `#[kani::proof]`, so a name that
/// exists as a plain helper cannot satisfy the check above.
#[test]
fn documented_kani_harnesses_are_actually_proofs() {
    let root = repo_root();
    let doc = read(&root.join("docs/FORMAL_VERIFICATION.md"));
    let proofs = read(&root.join("crates/keyrack-core/src/kani_proofs.rs"));

    for name in documented_harness_names(&doc) {
        let Some(offset) = proofs.find(&format!("fn {name}(")) else {
            continue; // reported by `documented_kani_harnesses_exist`
        };
        let preceding = &proofs[..offset];
        assert!(
            preceding
                .rsplit("#[kani::proof]")
                .next()
                .is_some_and(|between| !between.contains("fn ")),
            "harness `{name}` is documented as a Kani harness but is not annotated \
             `#[kani::proof]`"
        );
    }
}

/// Phrases that assert audit tampering is detectable from the log itself.
///
/// The first group names the absence of a key. The second does not: a doc can
/// make exactly the same claim without ever mentioning keys, which is how
/// `docs/WHY_KEYRACK.md` ("is detectable by replaying the hash chain") went
/// unnoticed by the first version of this control. Keying the trigger on the
/// phrasing one author happened to use reproduces the very failure the control
/// exists to catch, so the claim is matched, not the wording.
const KEYLESS_CLAIM_PHRASES: &[&str] = &[
    "with no key",
    "no key at all",
    "no key is needed",
    "no key or configuration",
    "from the log alone",
    "without a key",
    "is detectable",
    "are detectable",
    "always detectable",
    "detectable by",
];

/// A doc claiming detection must also say what it does not cover: the chain can
/// be recomputed from the edit point forward by anyone who can rewrite the
/// whole log, and tail-truncation breaks no link at all.
const REWRITE_BOUND_MARKERS: &[&str] = &["recomput", "rewrit", "authorship"];
const TRUNCATION_BOUND_MARKERS: &[&str] = &["truncat"];

/// Truncation has to be discussed *as a bound*, which means naming the only
/// thing that addresses it. Without this, an unrelated mention satisfies the
/// marker spuriously — the former `docs/CRYPTO_AND_COMPLIANCE_ANALYSIS.md` discussed TLV
/// "truncation attacks" in its LID section, nowhere near an audit claim.
const TRUNCATION_REMEDY_MARKERS: &[&str] = &["anchor", "witness", "checkpoint"];

/// `CHANGELOG.md` is an append-only historical record — past entries are not
/// rewritten when wording elsewhere improves — and its statement is about the
/// chain being re-derivable, not about what tampering is detectable.
const CLAIM_SCAN_EXEMPT: &[&str] = &["CHANGELOG.md"];

/// Documentation files the claim controls read. `.html` is included because
/// `site/index.html` carried claims ("production-ready", a "drop-in" shim)
/// that no control saw while only Markdown was scanned.
fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if !matches!(
                name.as_ref(),
                "target" | "node_modules" | ".git" | ".cache" | "dist" | ".astro"
            ) {
                markdown_files(&path, out);
            }
        } else if path
            .extension()
            .is_some_and(|e| e == "md" || e == "mdx" || e == "astro" || e == "html")
        {
            out.push(path);
        }
    }
}

/// Heading level of an ATX heading line, ignoring lines inside code fences —
/// a shell comment such as `# development only` is not a section heading.
fn heading_levels(lines: &[&str]) -> Vec<Option<usize>> {
    let mut fenced = false;
    lines
        .iter()
        .map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                fenced = !fenced;
                return None;
            }
            if fenced {
                return None;
            }
            let hashes = trimmed.chars().take_while(|c| *c == '#').count();
            ((1..=6).contains(&hashes) && trimmed[hashes..].starts_with(' ')).then_some(hashes)
        })
        .collect()
}

/// The innermost section containing `line`: from the nearest preceding heading
/// to the next heading of the same or higher level. Bounds stated in a
/// different section of a long document do not qualify the claim, which is the
/// looseness a whole-file substring check has.
fn enclosing_section(lines: &[&str], levels: &[Option<usize>], line: usize) -> String {
    let start = (0..=line).rev().find(|i| levels[*i].is_some());
    let (start, level) = match start {
        Some(i) => (i, levels[i].expect("heading")),
        None => (0, usize::MAX), // preamble before the first heading
    };
    let end = ((start + 1)..lines.len())
        .find(|i| levels[*i].is_some_and(|l| l <= level))
        .unwrap_or(lines.len());
    lines[start..end].join("\n")
}

/// Claim occurrences as `(line index, phrase)`. "without a key **path**" and
/// "without a key **file**" are configuration statements, not claims.
fn keyless_claims(lines: &[&str]) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        for phrase in KEYLESS_CLAIM_PHRASES {
            if line.match_indices(phrase).any(|(at, _)| {
                let rest = line[at + phrase.len()..].trim_start();
                !rest.starts_with("path") && !rest.starts_with("file")
            }) {
                found.push((idx, *phrase));
                break;
            }
        }
    }
    found
}

/// Guards against the failure mode this test was written for: the bounds on
/// keyless verification were added to the operator and demo docs while the
/// quickstart, integration guide and compliance posture kept claiming
/// detection without qualification. Prose review did not catch the split.
#[test]
fn keyless_audit_claims_state_their_bounds() {
    let root = repo_root();
    let mut docs = Vec::new();
    markdown_files(&root, &mut docs);
    if let Some(external) = std::env::var_os("KEYRACK_DOC_ROOT") {
        let external = PathBuf::from(external);
        assert!(
            external.is_dir(),
            "KEYRACK_DOC_ROOT must be a documentation directory"
        );
        let before = docs.len();
        markdown_files(&external, &mut docs);
        assert!(
            docs.len() > before,
            "KEYRACK_DOC_ROOT contains no documentation"
        );
    }
    assert!(
        !docs.is_empty(),
        "expected to find markdown files under the repo root"
    );

    let mut scanned = 0usize;
    let mut violations = Vec::new();
    for path in docs {
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        if CLAIM_SCAN_EXEMPT
            .iter()
            .any(|exempt| rel.to_string_lossy().as_ref() == *exempt)
        {
            continue;
        }

        let lower = read(&path).to_lowercase();
        let lines: Vec<&str> = lower.lines().collect();
        let levels = heading_levels(&lines);

        for (line, phrase) in keyless_claims(&lines) {
            scanned += 1;
            let section = enclosing_section(&lines, &levels, line);
            let has = |markers: &[&str]| markers.iter().any(|m| section.contains(m));

            let mut missing = Vec::new();
            if !has(REWRITE_BOUND_MARKERS) {
                missing.push("full-log rewrite");
            }
            if !(has(TRUNCATION_BOUND_MARKERS) && has(TRUNCATION_REMEDY_MARKERS)) {
                missing.push("tail-truncation");
            }

            if !missing.is_empty() {
                violations.push(format!(
                    "  {}:{} — claims detection from the log (\"{phrase}\"), and its section \
                     does not state the {} bound(s)",
                    rel.display(),
                    line + 1,
                    missing.join(" and ")
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "the audit-detection claim is stated without its bounds in {} place(s). \
         That claim is only true within them; state them in the same section as the \
         claim, or drop the claim.\n{}\n\n\
         Missing bounds are:\n\
         \x20 - full-log rewrite: repairing the chain only means recomputing every link \
         from the edit point forward, so a chain does not establish authorship. Signing \
         closes this.\n\
         \x20 - tail-truncation: dropping the newest events breaks no link, and signing \
         does not fix it either. This needs an external anchor.",
        violations.len(),
        violations.join("\n")
    );

    // Without this the control passes vacuously the moment the claim is
    // reworded past the trigger list, which is exactly how the first version
    // of it missed docs/WHY_KEYRACK.md.
    assert!(
        scanned >= 8,
        "expected the audit-detection claim in at least 8 places, found {scanned} — if it \
         was reworded, update KEYLESS_CLAIM_PHRASES so this stays a control rather than \
         lowering this floor"
    );
}

/// Authorization and audit cover key operations, not every request: health,
/// readiness and metrics never reach the PDP. A sentence that names
/// authorization, audit or the PDP together with "every operation", "every
/// RPC", "every request", "every handler" or "every call" is rejected. A
/// sentence about bypassing authorization (`always_allow`) is not a coverage
/// claim, and neither is a negated "not every" / "nor every" (as in "key
/// operations, not every request"). Input is one sentence from [`sentences`],
/// already lower-cased.
fn covers_every_operation(line: &str) -> bool {
    const SUBJECTS: &[&str] = &["authoriz", "audit", "pdp"];
    const TARGETS: &[&str] = &["operation", "rpc", "request", "handler", "call"];
    if !SUBJECTS.iter().any(|s| line.contains(s)) || line.contains("bypass") {
        return false;
    }
    line.match_indices("every ").any(|(at, _)| {
        let before = line[..at].trim_end();
        if before.ends_with(" not") || before.ends_with(" nor") || before == "not" {
            return false;
        }
        let rest = &line[at + "every ".len()..];
        let rest = ["grpc/rest ", "grpc ", "rest ", "keyrack "]
            .iter()
            .find_map(|p| rest.strip_prefix(p))
            .unwrap_or(rest);
        TARGETS.iter().any(|t| rest.starts_with(t))
    })
}

/// Sentences of a lower-cased document, each with the 1-based line it starts
/// on. Line wraps inside a paragraph are joined, so a sentence that wraps is
/// checked whole. A sentence ends at `.`, `!`, `?` or `;` followed by
/// whitespace, at a blank line, at a table-cell border (`|`) and at the start
/// of a list item, so separate table cells and bullets are never joined.
fn sentences(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start = 0usize;
    let flush = |current: &mut String, start: usize, out: &mut Vec<(usize, String)>| {
        let sentence = current.split_whitespace().collect::<Vec<_>>().join(" ");
        if !sentence.is_empty() {
            out.push((start, sentence));
        }
        current.clear();
    };
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        let list_item = trimmed.starts_with("- ")
            || trimmed.starts_with("+ ")
            || trimmed
                .split_once(". ")
                .is_some_and(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
        if trimmed.is_empty() || list_item {
            flush(&mut current, start, &mut out);
        }
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if current.trim().is_empty() {
                start = idx + 1;
            }
            if c == '|' {
                flush(&mut current, start, &mut out);
                continue;
            }
            current.push(c);
            if matches!(c, '.' | '!' | '?' | ';')
                && !matches!(chars.peek(), Some(n) if !n.is_whitespace())
            {
                flush(&mut current, start, &mut out);
            }
        }
        current.push(' ');
    }
    flush(&mut current, start, &mut out);
    out
}

/// Release copy is scanned in the public repo and, when requested, the actual
/// website tree. These controls reject the retired assertions wherever they
/// recur; they do not establish third-party certification or performance.
#[test]
fn release_claims_do_not_overstate_shipped_capabilities() {
    let root = repo_root();
    let mut docs = Vec::new();
    markdown_files(&root, &mut docs);
    if let Some(external) = std::env::var_os("KEYRACK_DOC_ROOT") {
        let external = PathBuf::from(external);
        assert!(
            external.is_dir(),
            "KEYRACK_DOC_ROOT must be a documentation directory"
        );
        let before = docs.len();
        markdown_files(&external, &mut docs);
        assert!(
            docs.len() > before,
            "KEYRACK_DOC_ROOT contains no documentation"
        );
    }
    let mut violations = Vec::new();
    for path in docs {
        if path
            .strip_prefix(&root)
            .is_ok_and(|p| p == Path::new("CHANGELOG.md"))
        {
            continue;
        }
        let text = read(&path).to_lowercase().replace(['`', '*'], "");
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for (code, rejected) in [
            (
                "FIPS_ACHIEVEMENT",
                flat.contains("fips 140-3 compliance is achieved"),
            ),
            (
                "COMPETITOR_AUDIT",
                flat.contains("no audit verifiability")
                    || flat.contains("you cannot independently verify their integrity")
                    || flat.contains("but cannot independently verify their integrity"),
            ),
            (
                "COMMUNITY_GOVERNANCE",
                flat.contains("core engine is community-driven"),
            ),
            ("WASM_EXPORT", flat.contains("wasmprovider")),
            (
                "BENCHMARK_METHODOLOGY",
                flat.contains("methodology published") || flat.contains("methodology is published"),
            ),
        ] {
            if rejected {
                violations.push(format!("{code}: {}", path.display()));
            }
        }
        for (line, sentence) in sentences(&text) {
            if covers_every_operation(&sentence) {
                violations.push(format!(
                    "EVERY_OPERATION: {}:{} says authorization or audit covers every \
                     operation, RPC, request, handler or call; scope it to key operations",
                    path.display(),
                    line
                ));
            }
        }
        for (line, value) in text.lines().enumerate() {
            if (value.contains("ghz") || value.contains("k6"))
                && !(value.contains("planned") || value.contains("proposed"))
            {
                violations.push(format!(
                    "BENCHMARK_TOOLS: {}:{} must identify proposed tools as planned",
                    path.display(),
                    line + 1
                ));
            }
        }
        // A wrapped-hierarchy claim needs its one-level scope in the same
        // prose unit: a wrapped key cannot yet wrap children.
        for _ in 0..wrapping_violations(&text) {
            violations.push(format!(
                "WRAPPING_SCOPE: {} must scope a wrapped key hierarchy to one level",
                path.display()
            ));
        }
        // A categorical backend-custody assertion needs its exportability
        // bound in the same paragraph, not somewhere else on the page.
        for paragraph in text.split("\n\n") {
            let claim = paragraph.contains("raw key material")
                && [
                    "never leaves",
                    "never sees",
                    "stays in the hsm",
                    "remains in the backend",
                ]
                .iter()
                .any(|phrase| paragraph.contains(phrase));
            if claim && !paragraph.contains("non-exportable") {
                violations.push(format!(
                    "KEY_EXPORT_BOUND: {} must scope custody to non-exportable keys",
                    path.display()
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "release claim violation(s):\n{}",
        violations.join("\n")
    );
}

/// HTML/Astro block elements that start a new prose unit.
const UNIT_OPEN: [&str; 10] = [
    "<article",
    "<div",
    "<section",
    "<li",
    "<ul",
    "<ol",
    "<table",
    "<tr",
    "<td",
    "<blockquote",
];
/// HTML/Astro block elements whose end closes the current prose unit.
const UNIT_CLOSE: [&str; 11] = [
    "</p>",
    "</article>",
    "</div>",
    "</section>",
    "</li>",
    "</ul>",
    "</ol>",
    "</table>",
    "</tr>",
    "</td>",
    "</blockquote>",
];

/// Whether a line is one or more complete HTML headings and nothing else:
/// `<hN …>…</hN>` repeated, with no other element or text around them.
fn html_headings_only(line: &str) -> bool {
    let mut rest = line.trim();
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        let Some(level) = rest
            .strip_prefix("<h")
            .and_then(|tail| tail.chars().next())
            .filter(|level| ('1'..='6').contains(level))
        else {
            return false;
        };
        let close = format!("</h{level}>");
        let Some(end) = rest.find(&close) else {
            return false;
        };
        rest = rest[end + close.len()..].trim_start();
    }
    true
}

/// Whether a unit holds only headings: every line is a Markdown `#` heading or
/// complete HTML headings with nothing else on the line.
fn heading_only(unit: &str) -> bool {
    let mut lines = unit
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .peekable();
    lines.peek().is_some() && lines.all(|line| line.starts_with('#') || html_headings_only(line))
}

/// Split documentation text into prose units: a unit ends at a blank or
/// whitespace-only line (CR, LF or CRLF), before an HTML block element opens
/// and after a paragraph or block element closes. A unit holding only
/// headings is joined to the next unit, so a heading and its own body (for
/// example a card's title and text) are checked together. An HTML block
/// opening is a barrier and a separate later heading ends the association, so
/// a pending heading never joins a new block or a sibling heading's body.
fn prose_units(text: &str) -> Vec<String> {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    // `None` marks a block barrier between raw units.
    let mut raw: Vec<Option<String>> = Vec::new();
    let mut current = String::new();
    let flush = |current: &mut String, raw: &mut Vec<Option<String>>| {
        let unit = current.trim();
        if !unit.is_empty() {
            raw.push(Some(unit.to_owned()));
        }
        current.clear();
    };
    for line in text.split('\n') {
        if line.trim().is_empty() {
            flush(&mut current, &mut raw);
            continue;
        }
        let mut rest = line;
        while let Some(next) = rest.chars().next() {
            if UNIT_OPEN.iter().any(|tag| rest.starts_with(tag)) {
                flush(&mut current, &mut raw);
                raw.push(None);
            }
            if let Some(tag) = UNIT_CLOSE.iter().find(|tag| rest.starts_with(**tag)) {
                current.push_str(tag);
                rest = &rest[tag.len()..];
                flush(&mut current, &mut raw);
                continue;
            }
            current.push(next);
            rest = &rest[next.len_utf8()..];
        }
        current.push('\n');
    }
    flush(&mut current, &mut raw);
    let mut units = Vec::new();
    let mut headings = String::new();
    for unit in raw {
        match unit {
            None => {
                if !headings.is_empty() {
                    units.push(std::mem::take(&mut headings));
                }
            }
            Some(unit) if heading_only(&unit) => {
                // A separate peer heading ends the pending one, which is then
                // checked on its own instead of borrowing a later body.
                if !headings.is_empty() {
                    units.push(std::mem::take(&mut headings));
                }
                headings.push_str(&unit);
                headings.push('\n');
            }
            Some(unit) => units.push(format!("{}{unit}", std::mem::take(&mut headings))),
        }
    }
    if !headings.is_empty() {
        units.push(headings);
    }
    units
}

/// Whether a lowercased prose unit claims a wrapped (KEK) key hierarchy without
/// stating that wrapping is one level deep.
fn wrapping_claim_unscoped(unit: &str) -> bool {
    let flat = unit.split_whitespace().collect::<Vec<_>>().join(" ");
    let claim = [
        "kek-wrapping",
        "kek wrapping",
        "wrapping hierarchy",
        "hierarchical key tree",
    ]
    .iter()
    .any(|phrase| flat.contains(phrase));
    let scoped = ["one level", "one-level", "single level", "single-level"]
        .iter()
        .any(|phrase| flat.contains(phrase));
    claim && !scoped
}

/// Number of prose units in lowercased `text` with an unscoped wrapping claim.
fn wrapping_violations(text: &str) -> usize {
    prose_units(text)
        .iter()
        .filter(|unit| wrapping_claim_unscoped(unit))
        .count()
}

#[test]
fn wrapping_rule_requires_the_one_level_scope_in_the_same_unit() {
    for (case, text, expected) in [
        (
            "adjacent cards: a qualifier in another card does not count",
            "<article><h3>hierarchical key trees</h3><p>kek-wrapping hierarchy.</p></article>\
             <article><h3>other</h3><p>one level of wrapping.</p></article>",
            1,
        ),
        (
            "same card: heading and body form one unit",
            "<article>\n<div class=\"f-icon\">t</div>\n<h3>hierarchical key trees</h3>\n\
             <p>parent-child keys; one level of parent wrapping.</p>\n</article>",
            0,
        ),
        (
            "crlf blank line separates paragraphs",
            "a kek-wrapping hierarchy.\r\n\r\nwrapping is one level deep.",
            1,
        ),
        (
            "whitespace-only line separates paragraphs",
            "a kek-wrapping hierarchy.\n   \nwrapping is one level deep.",
            1,
        ),
        (
            "markdown heading attaches to its body",
            "## hierarchical key trees\n\nparent-child keys with one level of wrapping.",
            0,
        ),
        (
            "markdown heading with an unscoped body",
            "## hierarchical key trees\n\nparent-child keys.\n\none level elsewhere.",
            1,
        ),
        (
            "list items are separate units",
            "<ul><li>kek-wrapping hierarchy</li><li>one level</li></ul>",
            1,
        ),
        (
            "one markdown paragraph across lines",
            "a kek-wrapping hierarchy,\nwrapped one level deep.",
            0,
        ),
        (
            "compact heading and body do not borrow a later paragraph",
            "<h3>hierarchical key trees</h3><p>parent-child keys.</p>\n<p>one level of wrapping.</p>",
            1,
        ),
        (
            "multiline html heading with its body",
            "<h3>\nhierarchical key trees\n</h3>\n<p>one level of wrapping.</p>",
            0,
        ),
        (
            "multiline html heading then a blank line stands alone",
            "<h3>\nhierarchical key trees\n</h3>\n\n<p>one level of wrapping.</p>",
            1,
        ),
        (
            "pending heading does not join another card",
            "<h3>hierarchical key trees</h3>\n<article><p>one level of wrapping.</p></article>",
            1,
        ),
        (
            "sibling headings do not chain to a later body",
            "## hierarchical key trees\n\n## other\n\none level of wrapping.",
            1,
        ),
        (
            "consecutive heading lines stay one heading unit",
            "## hierarchical key trees\n### details\n\nparent-child keys, one level of wrapping.",
            0,
        ),
        ("unrelated text", "key rotation and cascade disable", 0),
    ] {
        assert_eq!(wrapping_violations(text), expected, "{case}");
    }
}

/// Whether `text` says a demo is not run in CI. Line wraps and repeated
/// spaces are collapsed first.
fn says_not_in_ci(text: &str) -> bool {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text.contains("ci does not run") || text.contains("not run in ci")
}

/// Whether the README marks the demo whose link is `link` as not run in CI:
/// on the line that links it, or in the paragraph directly before a table
/// whose demo links are all outside `listed`. `lines` is the lower-cased
/// README and `levels` its heading levels.
fn demo_marked(lines: &[&str], levels: &[Option<usize>], listed: &[&str], link: &str) -> bool {
    lines.iter().enumerate().any(|(i, line)| {
        if !line.contains(link) {
            return false;
        }
        if says_not_in_ci(line) {
            return true;
        }
        if !line.trim_start().starts_with('|') {
            return false;
        }
        // The table block holding this row, and the paragraph before it.
        let top = (0..=i)
            .rev()
            .take_while(|j| lines[*j].trim_start().starts_with('|'))
            .last()
            .unwrap_or(i);
        let bottom = (i..lines.len())
            .take_while(|j| lines[*j].trim_start().starts_with('|'))
            .last()
            .unwrap_or(i);
        let only_unlisted = lines[top..=bottom].iter().all(|row| {
            !listed
                .iter()
                .any(|ci| row.contains(&format!("demos/{}/", ci.to_lowercase())))
        });
        let mut end = top;
        while end > 0 && lines[end - 1].trim().is_empty() {
            end -= 1;
        }
        let mut start = end;
        while start > 0 && !lines[start - 1].trim().is_empty() && levels[start - 1].is_none() {
            start -= 1;
        }
        // Document order, so a marker wrapped across lines still reads whole.
        only_unlisted && says_not_in_ci(&lines[start..end].join(" "))
    })
}

/// A demo the README lists is a claim that it works, so every directory under
/// `demos/` is either run by `scripts/run-demos-ci.sh` or marked as not run in
/// CI next to its own README entry: on the line that links it, or in the
/// paragraph directly before a table whose demo links are all outside
/// `ALL_DEMOS`. A marker elsewhere in the section does not cover a demo listed
/// among the CI-run ones.
#[test]
fn demos_run_in_ci_or_are_marked() {
    let root = repo_root();
    let script = read(&root.join("scripts/run-demos-ci.sh"));
    let listed: Vec<&str> = script
        .lines()
        .find_map(|line| line.strip_prefix("ALL_DEMOS=("))
        .and_then(|rest| rest.split(')').next())
        .expect("ALL_DEMOS=(...) in scripts/run-demos-ci.sh")
        .split_whitespace()
        .collect();
    assert!(!listed.is_empty(), "ALL_DEMOS is empty");
    let readme = read(&root.join("README.md")).to_lowercase();
    let lines: Vec<&str> = readme.lines().collect();
    let levels = heading_levels(&lines);
    let mut unmarked = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(root.join("demos"))
        .expect("demos/ directory")
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    for demo in entries {
        if listed.contains(&demo.as_str()) {
            continue;
        }
        let link = format!("demos/{}/", demo.to_lowercase());
        let marked = demo_marked(&lines, &levels, &listed, &link);
        if !marked {
            unmarked.push(demo);
        }
    }
    assert!(
        unmarked.is_empty(),
        "DEMO_NOT_IN_CI: demos/{} not in ALL_DEMOS and not marked in README.md as not run in CI",
        unmarked.join(", demos/")
    );
}

/// Truthful, qualified wording is not a coverage claim; the claim itself is.
#[test]
fn every_operation_rule_accepts_qualified_wording() {
    let claims = |text: &str| {
        sentences(&text.to_lowercase())
            .iter()
            .any(|(_, s)| covers_every_operation(s))
    };
    assert!(!claims(
        "Authorization and audit cover key operations, not every request."
    ));
    assert!(!claims("The PDP sees key operations, nor every call."));
    assert!(!claims(
        "always_allow bypasses authorization for every request."
    ));
    assert!(claims("Every operation is authorized by the PDP."));
    assert!(claims("Every KeyRack operation emits an audit event."));
    assert!(!claims("Key operations emit audit events."));
    assert!(claims("Authorization is checked for every\noperation."));
}

/// A marker wrapped across lines in the paragraph before its table counts; a
/// demo linked among the CI-run ones does not borrow it.
#[test]
fn demo_marker_reads_wrapped_paragraph_in_order() {
    let readme = "## demos\n\n| [a](demos/a/) | x |\n\nplus one more. it is not in the script, and ci does not\nrun it:\n\n| [b](demos/b/) | y |\n";
    let lines: Vec<&str> = readme.lines().collect();
    let levels = heading_levels(&lines);
    assert!(demo_marked(&lines, &levels, &["a"], "demos/b/"));
    let mixed = readme.replace(
        "| [a](demos/a/) | x |",
        "| [a](demos/a/) | x |\n| [c](demos/c/) | z |",
    );
    let lines: Vec<&str> = mixed.lines().collect();
    let levels = heading_levels(&lines);
    assert!(!demo_marked(&lines, &levels, &["a"], "demos/c/"));
    assert!(demo_marked(&lines, &levels, &["a"], "demos/b/"));
}
