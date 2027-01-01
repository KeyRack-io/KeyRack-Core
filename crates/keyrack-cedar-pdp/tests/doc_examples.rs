// Copyright 2026 KeyRack Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cedar policies in the documentation must load into the bundled engine,
//! and the integration guide's example must decide as the guide says.

use keyrack_cedar_pdp::engine::CedarEngine;
use keyrack_core::audit::AuditAction;
use keyrack_core::pdp::{
    AuthzRequest, Decision, Principal, RequestContext, Resource, PDP_API_VERSION,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn files(dir: &Path, extension: &str, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files(&path, extension, out);
        } else if path.extension().is_some_and(|e| e == extension) {
            out.push(path);
        }
    }
}

/// The bodies of the fenced code blocks tagged `cedar`.
fn cedar_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in markdown.lines() {
        let fence = line.trim_start();
        match current.as_mut() {
            None if fence == "```cedar" => current = Some(String::new()),
            Some(_) if fence.starts_with("```") => blocks.extend(current.take()),
            Some(block) => {
                block.push_str(line);
                block.push('\n');
            }
            None => {}
        }
    }
    assert!(current.is_none(), "unterminated cedar block");
    blocks
}

/// The entity types the bundled engine builds requests from.
const ENGINE_TYPES: [&str; 3] = ["KeyRack::Principal", "KeyRack::Resource", "KeyRack::Action"];

/// Entity type names written before `::"` in a policy, comments excluded.
fn entity_types(policy: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in policy.lines() {
        let code = line.split("//").next().unwrap_or("");
        let mut rest = code;
        while let Some(at) = rest.find("::\"") {
            let name: String = rest[..at]
                .chars()
                .rev()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            names.push(name);
            let after = &rest[at + 3..];
            rest = after.find('"').map_or("", |end| &after[end + 1..]);
        }
    }
    names
}

#[test]
fn documented_policies_load_into_the_bundled_engine() {
    let root = repo_root();
    let mut docs = Vec::new();
    files(&root.join("docs"), "md", &mut docs);
    let mut policies = Vec::new();
    for path in &docs {
        for block in cedar_blocks(&std::fs::read_to_string(path).unwrap()) {
            policies.push((path.clone(), block));
        }
    }
    let mut examples = Vec::new();
    files(&root.join("docs/examples"), "cedar", &mut examples);
    for path in examples {
        policies.push((path.clone(), std::fs::read_to_string(&path).unwrap()));
    }
    assert!(policies.len() >= 3, "no documented policies found");
    let mut failures = Vec::new();
    for (path, policy) in &policies {
        if let Err(e) = CedarEngine::new(policy, None) {
            failures.push(format!("{}: {e}", path.display()));
        }
        for name in entity_types(policy) {
            if !ENGINE_TYPES.contains(&name.as_str()) {
                failures.push(format!(
                    "{}: names `{name}`, which the bundled engine never produces",
                    path.display()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "CEDAR_EXAMPLE: {failures:#?}");
}

fn guide_example() -> String {
    let guide = std::fs::read_to_string(repo_root().join("docs/INTEGRATION_GUIDE.md")).unwrap();
    let blocks = cedar_blocks(&guide);
    assert_eq!(blocks.len(), 1, "the guide has one example policy");
    blocks[0].replace("<key LID>", "key-lid-1")
}

fn request(principal: &str, action: AuditAction, key: &str) -> AuthzRequest {
    AuthzRequest {
        pdp_api_version: PDP_API_VERSION.into(),
        request_id: "doc-example".into(),
        action,
        principal: Principal {
            id: principal.into(),
            principal_type: "Service".into(),
            attributes: BTreeMap::new(),
        },
        resource: Resource {
            id: key.into(),
            resource_type: "Key".into(),
            attributes: BTreeMap::new(),
        },
        context: RequestContext::default(),
    }
}

#[tokio::test]
async fn the_guide_example_decides_as_the_guide_says() {
    let engine = CedarEngine::new(&guide_example(), None).unwrap();
    for (principal, action, key, expected) in [
        (
            "billing-service",
            AuditAction::Encrypt,
            "key-lid-1",
            Decision::Permit,
        ),
        (
            "billing-service",
            AuditAction::Decrypt,
            "key-lid-1",
            Decision::Permit,
        ),
        (
            "billing-service",
            AuditAction::Encrypt,
            "key-lid-2",
            Decision::Forbid,
        ),
        (
            "billing-service",
            AuditAction::Sign,
            "key-lid-1",
            Decision::Forbid,
        ),
        (
            "other-service",
            AuditAction::Encrypt,
            "key-lid-1",
            Decision::Forbid,
        ),
    ] {
        let decision = engine
            .evaluate(&request(principal, action.clone(), key))
            .await
            .unwrap()
            .decision;
        assert_eq!(decision, expected, "{principal} {action:?} {key}");
    }
}
