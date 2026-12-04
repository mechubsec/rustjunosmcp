//! Lookup-quality benchmark for the embedded Junos API catalog.
//!
//! Runs every question in `catalog/benchmark/questions.json` through
//! `lookup_rpc` / `lookup_config` (limit 5, newest train of the family) and
//! gates recall@1 / recall@5 per (family, kind) on the floors in
//! `catalog/benchmark/baseline.json`.
//!
//! Update the floors after an intended ranking change:
//! `UPDATE_CATALOG_BENCHMARK=1 cargo test -p rust-junosmcp-core --test catalog_benchmark`

use std::collections::BTreeMap;
use std::path::PathBuf;

use rust_junosmcp_core::catalog::{Catalog, Family, Resolution, Train};
use serde::{Deserialize, Serialize};

const LIMIT: usize = 5;

#[derive(Deserialize)]
struct Question {
    #[serde(deserialize_with = "family_from_str")]
    family: Family,
    kind: Kind,
    query: String,
    expect: Vec<String>,
}

fn family_from_str<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Family, D::Error> {
    let name = String::deserialize(deserializer)?;
    name.parse().map_err(serde::de::Error::custom)
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Rpc,
    Config,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Rpc => "rpc",
            Kind::Config => "config",
        }
    }
}

/// Recall floors (or measurements), as fractions of the questions asked.
#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
struct Recall {
    recall_at_1: f64,
    recall_at_5: f64,
}

/// `family -> kind -> recall`, the shape of `baseline.json`.
type Baseline = BTreeMap<String, BTreeMap<String, Recall>>;

fn benchmark_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("catalog/benchmark")
}

/// The newest train the catalog holds for the family, via the clamp in resolve.
fn newest(catalog: &Catalog, question: &Question) -> Resolution {
    let requested = Train {
        major: u16::MAX,
        minor: u16::MAX,
    };
    match question.kind {
        Kind::Rpc => catalog.resolve_rpc(question.family, requested, None),
        Kind::Config => catalog.resolve_config(question.family, requested, None),
    }
}

/// Ranked answers (RPC names or config paths) for the question.
fn ranked(catalog: &Catalog, question: &Question) -> Vec<String> {
    let res = newest(catalog, question);
    match question.kind {
        Kind::Rpc => catalog
            .lookup_rpc(&res, &question.query, LIMIT)
            .into_iter()
            .map(|hit| hit.name)
            .collect(),
        Kind::Config => catalog
            .lookup_config(&res, &question.query, LIMIT)
            .into_iter()
            .map(|hit| hit.path)
            .collect(),
    }
}

/// True when `answer` exists in the newest train of the question's family, the
/// only train the benchmark searches. A config path is looked up by its exact
/// path, which `lookup_config` ranks first.
fn answer_exists(catalog: &Catalog, question: &Question, answer: &str) -> bool {
    let res = newest(catalog, question);
    match question.kind {
        Kind::Rpc => catalog.rpc(&res, answer).is_some_and(|hit| hit.in_train),
        Kind::Config => catalog
            .lookup_config(&res, answer, 1)
            .first()
            .is_some_and(|hit| hit.path == answer),
    }
}

/// Rounds down to 4 places so a stored floor never exceeds the measurement.
fn floor4(value: f64) -> f64 {
    (value * 10_000.0 + 1e-6).floor() / 10_000.0
}

#[test]
fn catalog_lookup_quality_meets_baseline() {
    let questions: Vec<Question> = serde_json::from_slice(
        &std::fs::read(benchmark_dir().join("questions.json")).expect("read questions.json"),
    )
    .expect("parse questions.json");
    let catalog = Catalog::embedded();

    // Fixture errors first: a typo in `expect` is not a recall miss.
    let fixture_errors: Vec<String> = questions
        .iter()
        .flat_map(|question| {
            let empty = question.expect.is_empty().then(|| {
                format!(
                    "{} {}: {:?} has no expect",
                    question.family,
                    question.kind.as_str(),
                    question.query
                )
            });
            let unknown = question
                .expect
                .iter()
                .filter(|answer| !answer_exists(catalog, question, answer))
                .map(|answer| {
                    format!(
                        "{} {}: {:?} expects {answer:?}, which is not in the catalog",
                        question.family,
                        question.kind.as_str(),
                        question.query
                    )
                });
            empty.into_iter().chain(unknown)
        })
        .collect();
    assert!(
        fixture_errors.is_empty(),
        "questions.json fixture errors:\n{}",
        fixture_errors.join("\n")
    );

    // (family, kind) -> (asked, hit@1, hit@5)
    let mut tally: BTreeMap<(Family, Kind), (usize, usize, usize)> = BTreeMap::new();
    let mut misses = Vec::new();
    for question in &questions {
        let hits = ranked(catalog, question);
        let rank = hits
            .iter()
            .position(|answer| question.expect.contains(answer));
        let entry = tally.entry((question.family, question.kind)).or_default();
        entry.0 += 1;
        entry.1 += usize::from(rank == Some(0));
        entry.2 += usize::from(rank.is_some());
        if rank != Some(0) {
            misses.push(format!(
                "  {} {} {:?}: {} (expected {:?}, got {:?})",
                question.family,
                question.kind.as_str(),
                question.query,
                rank.map_or("MISS@5".to_owned(), |rank| format!("rank {}", rank + 1)),
                question.expect,
                hits
            ));
        }
    }

    let mut measured = Baseline::new();
    eprintln!("\nfamily      kind    n   recall@1  recall@5");
    for ((family, kind), (asked, at_1, at_5)) in &tally {
        let recall = Recall {
            recall_at_1: floor4(*at_1 as f64 / *asked as f64),
            recall_at_5: floor4(*at_5 as f64 / *asked as f64),
        };
        eprintln!(
            "{:<11} {:<6} {:>3}  {:>7.1}%  {:>7.1}%",
            family.as_str(),
            kind.as_str(),
            asked,
            recall.recall_at_1 * 100.0,
            recall.recall_at_5 * 100.0
        );
        measured
            .entry(family.as_str().to_owned())
            .or_default()
            .insert(kind.as_str().to_owned(), recall);
    }
    eprintln!(
        "\nnot ranked first ({}):\n{}",
        misses.len(),
        misses.join("\n")
    );

    let baseline_path = benchmark_dir().join("baseline.json");
    if std::env::var("UPDATE_CATALOG_BENCHMARK").is_ok() {
        let json = serde_json::to_string_pretty(&measured).expect("serialize baseline");
        std::fs::write(&baseline_path, json + "\n").expect("write baseline.json");
        return;
    }

    let floors: Baseline = serde_json::from_slice(
        &std::fs::read(&baseline_path)
            .expect("read baseline.json; run with UPDATE_CATALOG_BENCHMARK=1"),
    )
    .expect("parse baseline.json");
    let mut regressions = Vec::new();
    for (family, kinds) in &measured {
        for (kind, now) in kinds {
            let Some(floor) = floors.get(family).and_then(|kinds| kinds.get(kind)) else {
                regressions.push(format!("{family} {kind}: no floor in baseline.json"));
                continue;
            };
            for (metric, now, floor) in [
                ("recall@1", now.recall_at_1, floor.recall_at_1),
                ("recall@5", now.recall_at_5, floor.recall_at_5),
            ] {
                if now + 1e-9 < floor {
                    regressions.push(format!(
                        "{family} {kind} {metric}: {now:.4} < floor {floor:.4}"
                    ));
                }
            }
        }
    }
    assert!(
        regressions.is_empty(),
        "catalog lookup quality regressed (update the baseline only for an intended change):\n{}",
        regressions.join("\n")
    );
}
