//! Package URLs for build units, so a report can be joined to an SBOM.
//!
//! An SBOM says which components a build contains; the report says what each component's
//! build-time code did. A purl is the key SBOM tools already use for a component, so
//! putting it on a unit lets a consumer attach one to the other without matching crate
//! names by hand. It does not make the report an SBOM: only crates whose build-time code
//! ran are in it.
//!
//! The spelling is the one `cargo-cyclonedx` writes for the same lockfile, because a key
//! that is correct and does not match is no use as a key.
//!
//! # When there is no purl
//!
//! `pkg:cargo/foo@1.0.0` with nothing after it means *foo on crates.io*. A path dependency
//! or a workspace member called `foo` is not that crate, so it gets no purl rather than a
//! wrong one. Nor does a crate the lockfile lists twice at one version from two sources,
//! or one whose source URL carries a credential.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::unit::UnitId;

const CRATES_IO: [&str; 2] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

/// The purl for one locked package, or `None` where one would mislead.
///
/// `source` is the lockfile's `source` string.
pub fn cargo_purl(name: &str, version: &str, source: &str) -> Option<String> {
    let base = format!("pkg:cargo/{name}@{version}");
    if CRATES_IO.contains(&source) {
        return Some(base);
    }
    let (kind, url) = source.split_once('+')?;
    if carries_a_credential(url) {
        return None;
    }
    match kind {
        "registry" | "sparse" => Some(format!("{base}?repository_url={}", encode(url))),
        "git" => {
            // Cargo writes `git+<url>[?branch=…]#<commit>`; a `vcs_url` is `git+<url>@<commit>`.
            // The branch is dropped because the commit already says which code it was.
            let (url, commit) = url.split_once('#')?;
            let url = url.split('?').next().unwrap_or(url);
            Some(format!(
                "{base}?vcs_url={}",
                encode(&format!("git+{url}@{commit}"))
            ))
        }
        _ => None,
    }
}

/// Every package in a `Cargo.lock` that has a purl.
///
/// A lockfile that does not parse gives an empty map: a report without purls is still a
/// report, and this must never be what fails a build.
pub fn purls_from_lockfile(text: &str) -> BTreeMap<UnitId, String> {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
        version: String,
        source: Option<String>,
    }

    let Ok(lock) = toml::from_str::<Lock>(text) else {
        return BTreeMap::new();
    };
    let mut found: BTreeMap<UnitId, Option<String>> = BTreeMap::new();
    for p in lock.package {
        let purl = p
            .source
            .as_deref()
            .and_then(|s| cargo_purl(&p.name, &p.version, s));
        found
            .entry(UnitId::new(p.name, p.version))
            // Seen before at this version: the unit's name and version cannot say which.
            .and_modify(|v| *v = None)
            .or_insert(purl);
    }
    found
        .into_iter()
        .filter_map(|(id, purl)| Some((id, purl?)))
        .collect()
}

/// Does this URL have a user or password in it that is not ssh's ordinary `git@`?
fn carries_a_credential(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    match authority.rsplit_once('@') {
        None => false,
        Some((user, _)) => scheme != "ssh" || user.contains(':'),
    }
}

/// Percent-encode a qualifier value, leaving `:` and `/` readable as the purl spec allows.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purls_are_spelled_the_way_cargo_cyclonedx_spells_them() {
        // Expected values copied from cargo-cyclonedx's output for the same locked packages.
        let cases = [
            (
                ("libz-sys", "1.1.33", CRATES_IO[0]),
                "pkg:cargo/libz-sys@1.1.33",
            ),
            (
                ("zstd-sys", "2.2.0+zstd.1.6.0", CRATES_IO[0]),
                "pkg:cargo/zstd-sys@2.2.0+zstd.1.6.0",
            ),
            (
                (
                    "gitdep",
                    "0.3.0",
                    "git+file:///w/gitdep?branch=main#654addb1",
                ),
                "pkg:cargo/gitdep@0.3.0?vcs_url=git%2Bfile:///w/gitdep%40654addb1",
            ),
        ];
        for ((name, version, source), want) in cases {
            assert_eq!(cargo_purl(name, version, source).as_deref(), Some(want));
        }
    }

    #[test]
    fn another_registry_is_named() {
        assert_eq!(
            cargo_purl("a", "1.0.0", "sparse+https://crates.corp.example/index/").as_deref(),
            Some("pkg:cargo/a@1.0.0?repository_url=https://crates.corp.example/index/")
        );
    }

    #[test]
    fn a_credential_in_a_source_url_never_reaches_a_purl() {
        for source in [
            "git+https://user:hunter2@example.com/r#abc",
            "git+https://ghp_token@example.com/r#abc",
            "git+ssh://git:hunter2@example.com/r#abc",
            "registry+https://token@example.com/index",
        ] {
            assert_eq!(cargo_purl("a", "1.0.0", source), None, "{source}");
        }
        assert!(cargo_purl("a", "1.0.0", "git+ssh://git@example.com/r#abc").is_some());
    }

    #[test]
    fn path_and_ambiguous_packages_have_no_purl() {
        let lock = format!(
            "version = 4\n\
             [[package]]\nname = \"local\"\nversion = \"0.1.0\"\n\
             [[package]]\nname = \"twice\"\nversion = \"1.0.0\"\nsource = \"{0}\"\n\
             [[package]]\nname = \"twice\"\nversion = \"1.0.0\"\nsource = \"git+https://x.example/t#a\"\n\
             [[package]]\nname = \"libc\"\nversion = \"0.2.192\"\nsource = \"{0}\"\n",
            CRATES_IO[0]
        );
        let got = purls_from_lockfile(&lock);
        assert_eq!(
            got.into_iter().collect::<Vec<_>>(),
            [(
                UnitId::new("libc", "0.2.192"),
                "pkg:cargo/libc@0.2.192".to_string()
            )]
        );
        assert!(purls_from_lockfile("not a lockfile [").is_empty());
    }
}
