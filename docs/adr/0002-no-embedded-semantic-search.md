# Do not add an embedded semantic layer to Junos API catalog lookup

`lookup_junos_api` ranks keyword queries with BM25 over name, CLI and description, a reviewed
Junos synonym table and one-edit typo tolerance (#713). #722 asked whether to add offline
embeddings on top, but only if the lookup-quality benchmark (#712,
`junos-catalog/tests/catalog_benchmark.rs`, 170 questions) still showed a gap afterwards. It does
not justify the cost, so we do not build it.

## Measured gap

Recall@1 / recall@5 on the newest train of each family, before and after BM25 (#713) and the junos-ex data fix (#718):

| family | kind | keyword count (before) | BM25 + synonyms (now) |
|---|---|---|---|
| junos-es | rpc | 25.6 / 41.0 | 69.2 / 87.2 |
| junos-es | config | 30.4 / 47.8 | 60.9 / 87.0 |
| junos-ex | rpc | 29.0 / 58.1 | 90.9 / 97.0 |
| junos-ex | config | 33.3 / 66.7 | 66.7 / 85.7 |
| junos-evo | rpc | 18.8 / 43.8 | 78.1 / 93.8 |
| junos-evo | config | 27.3 / 68.2 | 59.1 / 86.4 |

Of 170 questions, 17 are not in the top 5 and 30 are ranked 2 to 5. Reading the 17:

- About 8 are paraphrases with no shared vocabulary ("which node is primary in the HA pair",
  "what is plugged into each switch port", "what junos version is running"). An embedding model could
  plausibly help these. That is under 5% of questions, and a model's own misses on Junos jargon are
  unmeasured.
- The rest are ambiguity or structure, which embeddings do not fix: several defensible answers
  ("syslog server" against `system syslog host`), a parent against many near-identical children
  (`interfaces interface unit family inet address`), or an expected path that a one-word query
  ("syslog", "ip address") cannot single out.
- The recall@1 gap on config (59 to 67%) is mostly parent-versus-child ordering inside one hierarchy,
  which is a ranking-prior problem (the depth discount in `lookup.rs`), not a semantic one.

## Cost of the smallest embedded version

- A query must be embedded at run time, so the model ships in the binary: the smallest useful
  sentence model is about 23 MB quantised (MiniLM class), plus an inference runtime (`ort` brings a
  native library; `candle` or `tract` add tens of crates). The binary today carries about 8 MB of
  catalog data.
- Vectors for every entry: about 85,000 to 136,000 configuration paths per family, 2,700 to 6,900
  RPCs. At 384 dimensions and one byte each, that is 33 to 52 MB per family for configuration alone,
  roughly 100 MB across three families, before any index. Embedding RPCs only (about 13,000 entries,
  5 MB) is feasible but covers the half of the catalog where recall@5 is already 87 to 97%.
- A runtime embedder makes lookup results depend on floating-point inference, which weakens the
  determinism the catalog promises (identical answers for every caller, reviewable in CI), and
  adds a model licence and supply-chain item to review.

## Decision

No embedded semantic layer. Keep deterministic BM25 and extend the synonym table and ranking priors
from benchmark misses. Revisit only if the benchmark, grown with real unanswered `lookup_junos_api`
queries, shows recall@5 below about 80% on RPC lookup after the ranking work, and the RPC-only
vector set (about 5 MB) plus a sub-25 MB model is acceptable then.

## Consequences

- #722 is closed as not needed; no new dependency, no model weights, `just catalog` unchanged.
- The benchmark floors in `baseline.json` stay the gate: a future embedding or ranking change must
  raise them, never lower them.
- Paraphrase questions remain the known weak spot; a synonym entry per field-observed miss is the
  intended fix.
