"""Generate the embedded Junos API catalog (rpc-<family>.json.gz, config-<family>.json.gz) from a Juniper/yang checkout.

Usage: generate.py <yang-checkout> <out-dir> [--notes DIR] [--commit SHA] [--jobs N] [--manifest-only] [--refresh-notes]
Run with: uv run --with pyang==2.6.1 --with 'setuptools<81' python scripts/catalog/generate.py ...

Handles the three Juniper/yang layouts:
  23.1-23.2  <train>/<rel>/{common,junos-es,junos-ex}/{rpc,conf}-with-extensions/*.yang
  23.4+      <train>/<rel>/native/conf-and-rpcs/{common,junos-es,...}/{rpc,conf}-with-extensions/models/
  EVO        <train>/<rel>-EVO/native/conf-and-rpcs/{common,rpc-with-extensions,...}/models/  (family junos-evo)
From 24.2 upstream publishes junos-ex as a delta over junos (6 of 33 conf modules, fewer RPCs), so the junos-ex
catalog for those trains is the ex modules plus the `junos` family entries that junos-ex already had at EX_BASELINE_TRAIN.
Only the newest R release per train is used; trains before 23.1 are ignored.
"""

import argparse
import concurrent.futures
import dataclasses
import gzip
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

MIN_TRAIN = (23, 1)
FAMILIES = ("junos-es", "junos-ex")
EVO_FAMILY = "junos-evo"
KINDS = {"rpc": "rpcs", "conf": "config"}  # job kind -> plugin output key
STEMS = {"rpc": "rpc", "conf": "config"}  # job kind -> file stem and gap "kind"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
TRAIN_RE = re.compile(r"^(\d+)\.(\d+)$")
RELEASE_RE = re.compile(r"^(\d+\.\d+)R(\d+)(?:\.(\d+))?(-EVO)?$")
PLUGIN = pathlib.Path(__file__).resolve().parent / "junos_catalog.py"

# First train whose junos-ex modules are a delta over `junos`, and the last full junos-ex train that says
# which `junos` entries apply to EX.
EX_DELTA_FROM = (24, 2)
EX_BASELINE_TRAIN = "23.4"
_SYNTAX_DEBUG = "Juniper YANG syntax error: stray 'DEBUG - Unhandled Scenario in emit_list_key()' line"
# Known holes in Juniper/yang, keyed (train, family, kind, module); module "*" covers the whole job.
# Each lands in the data as a gap. A job that yields no data and is not listed here as "*" is fatal.
KNOWN_GAPS = {
    ("23.1", "junos-es", "conf", "junos-es-conf-wlan"):
        "Juniper YANG syntax error: unescaped quote in junos:pattern-message",
    ("24.2", "junos-es", "conf", "junos-es-conf-logical-systems"): _SYNTAX_DEBUG,
    ("24.2", "junos-es", "conf", "junos-es-conf-services"): _SYNTAX_DEBUG,
    ("24.2", "junos-es", "conf", "junos-es-conf-tenants"): _SYNTAX_DEBUG,
}


@dataclasses.dataclass
class Job:
    """One pyang run: a family's rpc or conf modules for one train."""

    train: str
    family: str
    kind: str
    models: pathlib.Path
    common: pathlib.Path
    overlay: bool = False  # the `junos` family's modules, filling a junos-ex delta train


@dataclasses.dataclass
class Result:
    """What main() wrote, for callers and tests."""

    files: dict
    gaps: list
    counts: dict


def _models_dir(path):
    models = path / "models"
    return models if models.is_dir() else path


def discover(checkout):
    """Yield a Job per (train, family, kind) from the newest R release of each train."""
    for train_dir in sorted(checkout.iterdir()):
        match = TRAIN_RE.match(train_dir.name)
        if not train_dir.is_dir() or not match or (int(match[1]), int(match[2])) < MIN_TRAIN:
            continue
        newest = {}  # is_evo -> (sort key, release dir)
        for release in train_dir.iterdir():
            rel = RELEASE_RE.match(release.name)
            if not release.is_dir() or not rel or rel[1] != train_dir.name:
                continue
            key = (int(rel[2]), int(rel[3] or 0))
            is_evo = rel[4] is not None
            if is_evo not in newest or key > newest[is_evo][0]:
                newest[is_evo] = (key, release)
        for is_evo, (_, release) in sorted(newest.items()):
            native = release / "native" / "conf-and-rpcs"
            base = native if native.is_dir() else release
            common = _models_dir(base / "common")
            family_dirs = {EVO_FAMILY: base} if is_evo else {family: base / family for family in FAMILIES}
            for family, family_dir in family_dirs.items():
                for kind in KINDS:
                    models = _models_dir(family_dir / f"{kind}-with-extensions")
                    if models.is_dir():
                        yield Job(train_dir.name, family, kind, models, common)
                    fill = _models_dir(base / "junos" / f"{kind}-with-extensions")
                    if family == "junos-ex" and (int(match[1]), int(match[2])) >= EX_DELTA_FROM and fill.is_dir():
                        yield Job(train_dir.name, family, kind, fill, common, overlay=True)


def run_pyang(job):
    """Run the junos-catalog pyang plugin over one job.

    Returns (job, data or None, [(module, reason), ...]); data is None when pyang wrote nothing
    or emitted no module at all.
    """
    files = sorted(job.models.glob("*.yang"))
    with tempfile.TemporaryDirectory() as tmp:
        # --plugindir imports every .py in the dir, so give pyang a dir holding only the plugin.
        plugin_dir = pathlib.Path(tmp) / "plugin"
        plugin_dir.mkdir()
        (plugin_dir / PLUGIN.name).symlink_to(PLUGIN)
        out_file = pathlib.Path(tmp) / "out.json"
        cmd = ["pyang", "--plugindir", str(plugin_dir), "-f", "junos-catalog", "-o", str(out_file),
               "-p", str(job.common), "-p", str(job.models), *map(str, files)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        data = json.loads(out_file.read_text()) if out_file.exists() else None
    errors = [line for line in proc.stderr.splitlines() if ": error: " in line]
    if data is None or not data["modules"]:
        return job, None, [("*", f"pyang produced no data: {(errors or ['no output'])[0]}")]
    missing = [(s["module"], s["reason"]) for s in data["skipped"]]
    seen = set(data["modules"]) | {s["module"] for s in data["skipped"]}
    for path in files:
        name = path.name.split("@")[0].removesuffix(".yang")
        if name not in seen:
            reason = next((line for line in errors if line.startswith(str(path))), "did not parse")
            missing.append((name, reason))
    return job, data, missing


def fill_ex_delta(per_kind, overlays):
    """Add to each junos-ex delta train the overlay entries (`junos` family) junos-ex already had at
    EX_BASELINE_TRAIN; entries the ex modules define win. overlays: {(kind, train): {name: body}}."""
    for (kind, train), entries in overlays.items():
        ex = per_kind[kind].get("junos-ex", {})
        baseline = ex.get(EX_BASELINE_TRAIN)
        if train not in ex or not baseline:
            continue
        for name, body in entries.items():
            if name in baseline and name not in ex[train]:
                ex[train][name] = body


def merge(per_train, gap_trains):
    """per_train: {family: {train: {name: body}}} -> {family: {name: [variant, ...]}}.

    Consecutive trains (in the family's own train order) with an identical body share one variant.
    An entry missing from a train in gap_trains[family] (data known incomplete) is carried through
    that train unchanged instead of being read as removed.
    """
    families = {}
    for family, trains in sorted(per_train.items()):
        entries = {}
        previous = None
        for train in sorted(trains, key=_train_key):
            present = trains[train]
            for name, body in present.items():
                variants = entries.setdefault(name, [])
                last = variants[-1] if variants else None
                if last and last["body"] == body and last["trains"][-1] == previous:
                    last["trains"].append(train)
                else:
                    variants.append({"trains": [train], "body": body})
            if train in gap_trains.get(family, ()):
                for name, variants in entries.items():
                    if name not in present and variants[-1]["trains"][-1] == previous:
                        variants[-1]["trains"].append(train)
            previous = train
        families[family] = {
            name: [{"trains": v["trains"], **v["body"]} for v in variants]
            for name, variants in sorted(entries.items())
        }
    return families


COLLAPSED_NOTES = {
    "logical-systems": "Contains the full root hierarchy for each logical system; look up the root path instead.",
    "tenants": "Contains the full root hierarchy for each tenant; look up the root path instead.",
}


DOC_URL_RE = re.compile(r"https://www\.juniper\.net/documentation/[^\s)>\]]+")


def attach_notes(entries, notes_dir, kind):
    """Add `note` to every variant of an entry: the collapse note for logical-systems/tenants (config),
    then notes/<kind>/<name>.md (spaces as dashes), joined by a blank line. The first Juniper documentation
    link in a note file becomes `doc_url`. Warns on stderr for a note file without one."""
    for name, variants in entries.items():
        parts = [COLLAPSED_NOTES[name]] if kind == "config" and name in COLLAPSED_NOTES else []
        note_file = notes_dir / kind / f"{name.replace(' ', '-')}.md" if notes_dir else None
        doc_url = None
        if note_file and note_file.is_file():
            text = note_file.read_text().strip()
            parts.append(text)
            link = DOC_URL_RE.search(text)
            doc_url = link.group(0).rstrip(".,") if link else None
            if not doc_url:
                print(f"warning: note {note_file} has no Juniper documentation link", file=sys.stderr)
        for variant in variants:
            variant.pop("note", None)
            variant.pop("doc_url", None)
            if parts:
                variant["note"] = "\n\n".join(parts)
            if doc_url:
                variant["doc_url"] = doc_url


def check_notes_match_entries(notes_dir, names_by_kind):
    """Exit if a note file names no catalog entry in any family (a typo would silently drop it)."""
    for kind, names in names_by_kind.items():
        known = {name.replace(" ", "-") for name in names}
        for note_file in sorted((notes_dir / kind).glob("*.md")) if notes_dir else []:
            if note_file.stem not in known:
                sys.exit(f"error: note {note_file} names no {kind} catalog entry")


def intern_outputs(entries):
    """Replace each variant's output tree with an index into the returned list of distinct trees."""
    outputs, index = [], {}
    for variants in entries.values():
        for variant in variants:
            key = json.dumps(variant["output"], sort_keys=True)
            if key not in index:
                index[key] = len(outputs)
                outputs.append(variant["output"])
            variant["output"] = index[key]
    return outputs


def write_catalog(out_dir, stem, document):
    """Write <stem>.json.gz (ruling P8: always gzip) and drop a stale plain <stem>.json. Return (path, raw size)."""
    raw = json.dumps(document, separators=(",", ":"), sort_keys=True).encode()
    path = out_dir / f"{stem}.json.gz"
    path.write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
    (out_dir / f"{stem}.json").unlink(missing_ok=True)
    return path, len(raw)


def write_manifest(out_dir, notes_dir):
    """Write manifest.json: the Juniper/yang source, trains per family and note count, which srxmcp_status reports
    without decoding the catalog. Read back from the written rpc-<family>.json.gz files."""
    manifest = {"families": {}, "notes": len(list(notes_dir.glob("*/*.md"))) if notes_dir else 0}
    for path in sorted(out_dir.glob("rpc-*.json.gz")):
        document = json.loads(gzip.decompress(path.read_bytes()))
        manifest["source"] = document["source"]
        manifest["families"].update({family: document["trains"] for family in document["families"]})
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def refresh_notes(out_dir, notes_dir):
    """Re-attach notes and doc_url to the data already in out_dir, without a Juniper/yang checkout."""
    for path in sorted(out_dir.glob("*-junos-*.json.gz")):
        stem = path.name.split("-", 1)[0]
        document = json.loads(gzip.decompress(path.read_bytes()))
        for entries in document["families"].values():
            attach_notes(entries, notes_dir, stem)
        write_catalog(out_dir, path.name.removesuffix(".json.gz"), document)


def _train_key(train):
    major, minor = train.split(".")
    return int(major), int(minor)


def _source_commit(parser, commit, checkout):
    """The Juniper/yang commit: --commit, else the checkout's git HEAD; must be a full SHA."""
    if commit is None:
        proc = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True)
        commit = proc.stdout.strip() if proc.returncode == 0 else ""
    if not SHA_RE.match(commit):
        parser.error(f"need a 40-hex Juniper/yang commit (--commit or a git checkout), got {commit!r}")
    return commit


def main(argv=None):
    """Generate the catalog; print skipped modules and counts. Returns a Result."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("checkout", type=pathlib.Path)
    parser.add_argument("out_dir", type=pathlib.Path)
    parser.add_argument("--notes", type=pathlib.Path)
    parser.add_argument("--commit", help="Juniper/yang commit (default: git HEAD of checkout)")
    parser.add_argument("--manifest-only", action="store_true", help="only rewrite manifest.json from out_dir's data")
    parser.add_argument("--refresh-notes", action="store_true", help="only re-attach --notes to out_dir's data")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    args = parser.parse_args(argv)

    if args.manifest_only:
        write_manifest(args.out_dir, args.notes)
        return None
    if args.refresh_notes:
        refresh_notes(args.out_dir, args.notes)
        return None
    commit = _source_commit(parser, args.commit, args.checkout)
    jobs = list(discover(args.checkout))
    if not jobs:
        parser.error(f"no Junos YANG trains >= 23.1 found under {args.checkout}")
    per_kind = {kind: {} for kind in KINDS}
    overlays = {}
    gaps, fatal = [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for job, data, missing in pool.map(run_pyang, jobs):
            if job.overlay:
                # A module lost from the overlay would read as removed from EX, so any loss is fatal.
                if data is None or missing:
                    fatal.append(f"{job.train} junos {job.kind} (fills junos-ex): {missing[0][0]}: {missing[0][1]}")
                else:
                    overlays[(job.kind, job.train)] = data[KINDS[job.kind]]
                continue
            job_key = (job.train, job.family, job.kind)
            known = {module: reason for (*key, module), reason in KNOWN_GAPS.items() if tuple(key) == job_key}
            if data is None and "*" not in known:
                fatal.append(f"{' '.join(job_key)}: {missing[0][1]}")
            if data is not None and "*" in known:
                missing.append(("*", known["*"]))
            for module, reason in missing:
                gaps.append({"train": job.train, "family": job.family, "kind": STEMS[job.kind],
                             "module": module, "reason": known.get(module, reason)})
            per_kind[job.kind].setdefault(job.family, {})[job.train] = data[KINDS[job.kind]] if data else {}
    fill_ex_delta(per_kind, overlays)
    if fatal:
        for failure in fatal:
            print(f"error: {failure}", file=sys.stderr)
        sys.exit("error: pyang produced no data for jobs not in KNOWN_GAPS")

    source = {"repo": "Juniper/yang", "commit": commit}
    trains = sorted({job.train for job in jobs}, key=_train_key)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    files, counts = {}, {}
    names_by_kind = {stem: set() for stem in STEMS.values()}
    for kind, stem in STEMS.items():
        gap_trains = {}
        for gap in gaps:
            if gap["kind"] == stem:
                gap_trains.setdefault(gap["family"], set()).add(gap["train"])
        for family, entries in merge(per_kind[kind], gap_trains).items():
            attach_notes(entries, args.notes, stem)
            names_by_kind[stem].update(entries)
            family_gaps = [g for g in gaps if g["kind"] == stem and g["family"] == family]
            document = {"source": source, "trains": trains, "families": {family: entries}, "gaps": family_gaps}
            if kind == "rpc":
                document["outputs"] = intern_outputs(entries)
            path, raw_size = write_catalog(args.out_dir, f"{stem}-{family}", document)
            files[path.name] = {"raw": raw_size, "written": path.stat().st_size}
            counts[f"{stem}-{family}"] = len(entries)

    check_notes_match_entries(args.notes, names_by_kind)
    write_manifest(args.out_dir, args.notes)
    for gap in gaps:
        print(f"gap: {gap['train']} {gap['family']} {gap['kind']} {gap['module']}: {gap['reason']}", file=sys.stderr)
    print(json.dumps({"files": files, "counts": counts, "gaps": len(gaps)}, indent=2))
    return Result(files, gaps, counts)


if __name__ == "__main__":
    main()
