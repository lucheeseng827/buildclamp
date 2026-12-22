//! What a change made build-time code start doing: two reports, compared.
//!
//! The moment a supply-chain change can be reviewed is the pull request that bumps a
//! dependency. This compares the report of the build before with the report of the build
//! after, and lists every capability a crate's build-time code used in the second and not
//! in the first.
//!
//! # What it compares, and what it leaves out
//!
//! Crates are matched by name and unit kind. A version present in both reports is compared
//! with itself; a new version is compared with everything the versions in the base used.
//! Only a *capability* counts as new. A crate that already reached the network and now
//! reaches a different host is not listed: addresses rotate, and holding destinations is
//! what `net-destinations` in the policy is for.
//!
//! A report holds the units cargo ran, and cargo skips what is already built. A unit
//! missing from a report is therefore not evidence of anything, and [`ReportDiff`] carries
//! those as facts to print rather than as findings.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::report::{Report, UnitRecord};

/// The version of the JSON form.
pub const DIFF_FORMAT_VERSION: u32 = 1;

/// How many targets one change names before it counts the rest.
const TARGET_LIMIT: usize = 3;

/// A capability in the head report that the base has no record of for this crate.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct NewCapability {
    pub name: String,
    pub version: String,
    /// The unit kind, spelled as in the report.
    pub kind: String,
    /// The versions this was compared with. Empty when the base has no such crate.
    pub base_versions: Vec<String>,
    pub capability: String,
    /// The first few things it was used on.
    pub targets: Vec<String>,
    /// How many further distinct targets there were.
    pub more_targets: usize,
    /// Did the head run's policy cover every one of these requests?
    pub granted: bool,
}

/// The result of comparing two reports.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ReportDiff {
    pub format_version: u32,
    pub new_capabilities: Vec<NewCapability>,
    /// Crates with a unit in the base and none in the head: removed, or not rebuilt.
    pub only_in_base: Vec<String>,
    /// Ways the two runs differ that make the comparison weaker than it looks.
    pub caveats: Vec<String>,
}

/// Why two reports could not be compared.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DiffError {
    /// Not a clean answer: with nothing recorded there is nothing to compare.
    #[error(
        "the {side} report records no build units, so there is nothing to compare. Cargo \
         skips what is already built; run the build in a clean target directory"
    )]
    NoUnits { side: &'static str },
}

/// One crate's units of one kind at one version.
type Key = (String, String, String);

/// capability → (targets in order of name, every request granted)
type Used = BTreeMap<String, (BTreeSet<String>, bool)>;

fn index(units: &[UnitRecord]) -> BTreeMap<Key, Used> {
    let mut out: BTreeMap<Key, Used> = BTreeMap::new();
    for u in units {
        // One build script can run twice in a build, so this accumulates.
        let used = out
            .entry((u.id.name.clone(), u.kind.to_string(), u.id.version.clone()))
            .or_default();
        for c in u.observed.iter() {
            used.entry(c.to_string())
                .or_insert_with(|| (BTreeSet::new(), true));
        }
        for r in &u.requests {
            let e = used
                .entry(r.capability.to_string())
                .or_insert_with(|| (BTreeSet::new(), true));
            e.0.insert(r.target.clone());
            e.1 &= !r.outcome.is_ungranted();
        }
    }
    out
}

/// Compare two reports. `base` is the build before the change, `head` the build after.
pub fn diff(base: &Report, head: &Report) -> Result<ReportDiff, DiffError> {
    for (side, r) in [("base", base), ("head", head)] {
        if r.units.is_empty() {
            return Err(DiffError::NoUnits { side });
        }
    }

    let before = index(&base.units);
    let after = index(&head.units);
    let mut new_capabilities = Vec::new();

    for ((name, kind, version), used) in &after {
        let same = before.get_key_value(&(name.clone(), kind.clone(), version.clone()));
        let compared: Vec<(&Key, &Used)> = match same {
            Some(one) => vec![one],
            None => before
                .iter()
                .filter(|((n, k, _), _)| n == name && k == kind)
                .collect(),
        };
        for (capability, (targets, granted)) in used {
            if compared.iter().any(|(_, u)| u.contains_key(capability)) {
                continue;
            }
            new_capabilities.push(NewCapability {
                name: name.clone(),
                version: version.clone(),
                kind: kind.clone(),
                base_versions: compared.iter().map(|((_, _, v), _)| v.clone()).collect(),
                capability: capability.clone(),
                targets: targets.iter().take(TARGET_LIMIT).cloned().collect(),
                more_targets: targets.len().saturating_sub(TARGET_LIMIT),
                granted: *granted,
            });
        }
    }

    let names = |m: &BTreeMap<Key, Used>| -> BTreeSet<String> {
        m.keys().map(|(n, _, _)| n.clone()).collect()
    };
    let only_in_base = names(&before).difference(&names(&after)).cloned().collect();

    let mut caveats = Vec::new();
    if base.run.target != head.run.target {
        caveats.push(format!(
            "the two builds were for different targets ({} and {}), and a build script can \
             behave differently on each",
            base.run.target.as_deref().unwrap_or("not recorded"),
            head.run.target.as_deref().unwrap_or("not recorded"),
        ));
    }
    if base.mode != head.mode {
        caveats.push(format!(
            "one build ran in {} mode and the other in {}; a refused build script stops \
             early and shows less of what it does",
            base.mode.as_str(),
            head.mode.as_str(),
        ));
    }
    if base.cargo_command != head.cargo_command {
        caveats.push(format!(
            "the two builds ran different commands (`{}` and `{}`)",
            base.cargo_command.join(" "),
            head.cargo_command.join(" "),
        ));
    }

    Ok(ReportDiff {
        format_version: DIFF_FORMAT_VERSION,
        new_capabilities,
        only_in_base,
        caveats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Capability, CapabilitySet};
    use crate::envelope::Envelope;
    use crate::policy::Mode;
    use crate::report::{Attribution, Outcome, Request};
    use crate::unit::{UnitId, UnitKind};

    fn request(c: Capability, target: &str, outcome: Outcome) -> Request {
        Request {
            at_ms: 1,
            tid: 1,
            capability: c.into(),
            syscall: "x".into(),
            target: target.into(),
            outcome,
            attribution: Attribution::Unit,
        }
    }

    fn unit(name: &str, version: &str, requests: Vec<Request>) -> UnitRecord {
        let used: Vec<Capability> = requests
            .iter()
            .filter_map(|r| r.capability.copied())
            .collect();
        UnitRecord {
            id: UnitId::new(name, version),
            kind: UnitKind::BuildScriptCompile.into(),
            source: None,
            purl: None,
            instance: None,
            envelope: Envelope::build_script_default(),
            tiers: BTreeMap::new(),
            env_scrubbed: Vec::new(),
            observed: CapabilitySet::of(&used),
            requests,
            proc_macros_in_closure: Vec::new(),
            exit_code: Some(0),
            signal: None,
            duration_ms: 1,
        }
    }

    fn report(units: Vec<UnitRecord>) -> Report {
        let mut r = Report::new("0", Mode::Observe, vec!["build".into()]);
        r.units = units;
        r
    }

    fn cc() -> Request {
        request(Capability::Exec, "/usr/bin/cc", Outcome::Granted)
    }

    fn connect() -> Request {
        request(Capability::Net, "1.2.3.4:443", Outcome::WouldBeUngranted)
    }

    #[test]
    fn an_update_that_starts_connecting_is_exactly_one_line() {
        let base = report(vec![unit("foo", "1.2.0", vec![cc()])]);
        let head = report(vec![unit("foo", "1.3.0", vec![cc(), connect(), connect()])]);
        let d = diff(&base, &head).unwrap();
        assert_eq!(d.new_capabilities.len(), 1);
        let n = &d.new_capabilities[0];
        assert_eq!((n.name.as_str(), n.version.as_str()), ("foo", "1.3.0"));
        assert_eq!(n.base_versions, ["1.2.0"]);
        assert_eq!(n.capability, "net");
        assert_eq!(n.targets, ["1.2.3.4:443"]);
        assert!(!n.granted);
        assert!(d.caveats.is_empty());
    }

    #[test]
    fn an_update_that_changes_nothing_is_no_lines() {
        let base = report(vec![unit("foo", "1.2.0", vec![cc()])]);
        let head = report(vec![unit("foo", "1.3.0", vec![cc()])]);
        assert!(diff(&base, &head).unwrap().new_capabilities.is_empty());
    }

    #[test]
    fn a_dependency_the_base_never_had_lists_what_it_does() {
        let base = report(vec![unit("foo", "1.2.0", vec![cc()])]);
        let head = report(vec![
            unit("foo", "1.2.0", vec![cc()]),
            unit("bar", "0.1.0", vec![cc()]),
        ]);
        let d = diff(&base, &head).unwrap();
        assert_eq!(d.new_capabilities.len(), 1);
        assert_eq!(d.new_capabilities[0].name, "bar");
        assert!(d.new_capabilities[0].base_versions.is_empty());
        assert!(d.new_capabilities[0].granted);
    }

    #[test]
    fn another_version_does_not_vouch_for_one_the_base_has() {
        // 2.0 already connected; 1.2 did not and now does. That is news about 1.2.
        let base = report(vec![
            unit("foo", "1.2.0", vec![cc()]),
            unit("foo", "2.0.0", vec![connect()]),
        ]);
        let head = report(vec![unit("foo", "1.2.0", vec![cc(), connect()])]);
        let d = diff(&base, &head).unwrap();
        assert_eq!(d.new_capabilities.len(), 1);
        assert_eq!(d.new_capabilities[0].base_versions, ["1.2.0"]);
    }

    #[test]
    fn a_report_with_no_units_is_not_a_clean_answer() {
        let some = report(vec![unit("foo", "1.2.0", vec![])]);
        let none = report(vec![]);
        assert_eq!(diff(&none, &some), Err(DiffError::NoUnits { side: "base" }));
        assert_eq!(diff(&some, &none), Err(DiffError::NoUnits { side: "head" }));
    }

    #[test]
    fn what_the_head_did_not_run_and_how_the_runs_differ_are_said() {
        let base = report(vec![
            unit("foo", "1.0.0", vec![]),
            unit("gone", "1.0.0", vec![]),
        ]);
        let mut head = report(vec![unit("foo", "1.0.0", vec![])]);
        head.mode = Mode::Enforce;
        head.run.target = Some("aarch64-unknown-linux-gnu".into());
        head.cargo_command = vec!["test".into()];
        let d = diff(&base, &head).unwrap();
        assert_eq!(d.only_in_base, ["gone"]);
        assert_eq!(d.caveats.len(), 3);
    }
}
