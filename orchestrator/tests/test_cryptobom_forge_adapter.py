"""Control flow of the cryptobom-forge pipeline with stubbed `codeql` and `cryptobom` executables."""
import json
import stat
from pathlib import Path

from orchestrator.baseline import Case
from orchestrator.config import Config
from orchestrator.tools import load_specs, make_adapter
from orchestrator.tools.base import ToolVersion
from orchestrator.tools.cryptobom_forge import query_metadata, results_file, source_archive

# Enough of the CodeQL CLI for the adapter.  Kinds and result shapes come from the stub query files, and
# `database analyze` fails on a table query the way CodeQL does.
CODEQL_STUB = r'''#!/usr/bin/env python3
import json, os, re, sys
from pathlib import Path
args = sys.argv[1:]


def opt(name):
    return next(a.split("=", 1)[1] for a in args if a.startswith(name + "="))


def queries(paths):
    out = []
    for p in map(Path, paths):
        out += sorted(str(f) for f in p.rglob("*.ql")) if p.is_dir() else [str(p)]
    return out


def kind(query):
    m = re.search(r"@kind\s+(\S+)", Path(query).read_text())
    return m.group(1) if m else None


def pack(query):
    for parent in Path(query).parents:
        if (parent / "qlpack.yml").is_file():
            name = re.search(r"^name:\s*(\S+)", (parent / "qlpack.yml").read_text(), re.M).group(1)
            return name, Path(query).relative_to(parent)
    return "unknown", Path(Path(query).name)


def result(message, line):
    return {"message": {"text": message}, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "Main.java"}, "region": {"startLine": line, "startColumn": 5, "endColumn": 20},
        "contextRegion": {"startLine": line - 2, "endLine": line + 2,
                          "snippet": {"text": "a\nb\n" + message + "\nd\ne"}}}}]}


def sarif(out, results):
    Path(out).write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {
        "name": "CodeQL", "organization": "GitHub", "semanticVersion": "2.27.5"}}, "results": results}]}))


if args[:1] == ["version"]:
    print(json.dumps({"version": "2.27.5"})); sys.exit(0)
if args[:2] == ["resolve", "queries"]:
    if os.environ.get("STUB_RESOLVE_FAILS"):
        sys.exit(2)
    print(json.dumps(queries([a for a in args[2:] if not a.startswith("-")]))); sys.exit(0)
if args[:2] == ["database", "create"]:
    db = Path(args[2]); db.mkdir(parents=True, exist_ok=True)
    (db / "codeql-database.yml").write_text("sourceLocationPrefix: " + opt("--source-root") + "\n")
    (db / "src.zip").write_bytes(b"PK\x05\x06" + b"\0" * 18)
    sys.exit(0)
if args[:2] == ["database", "analyze"]:
    qs = queries([a for a in args[3:] if not a.startswith("-")])
    if any(kind(q) == "table" for q in qs):
        sys.stderr.write('A fatal error occurred: Could not process query metadata for x.bqrs.\n'
                         'Error was: Unknown kind "Table". [UNSUPPORTED_KIND]\n')
        sys.exit(2)
    sarif(opt("--output"), [result("hashlib.sha256(MESSAGE).digest() " + Path(q).stem, 86) for q in qs]); sys.exit(0)
if args[:2] == ["database", "run-queries"]:
    if os.environ.get("STUB_RUN_QUERIES_FAILS"):
        sys.stderr.write("A fatal error occurred: evaluation ran out of memory\n"); sys.exit(2)
    for q in queries([a for a in args[3:] if not a.startswith("-")]):
        name, rel = pack(q)
        bqrs = Path(args[2]) / "results" / name / rel.with_suffix(".bqrs")
        bqrs.parent.mkdir(parents=True, exist_ok=True)
        bqrs.write_text(json.dumps({"query": q}))
    sys.exit(0)
if args[:2] == ["bqrs", "interpret"]:
    query = json.loads(Path(args[-1]).read_text())["query"]
    columns = re.search(r"^select (.*)$", Path(query).read_text(), re.M).group(1).split(",")
    if len(columns) < 2:
        sys.stderr.write("A fatal error occurred: Could not process query metadata for x.bqrs.\n"
                         "Error was: Expected result pattern(s) are not present for problem query: "
                         "Expected at least 2 columns. [INVALID_RESULT_PATTERNS]\n")
        sys.exit(2)
    sarif(opt("--output"), [result(columns[1].strip().strip('"'), 30)]); sys.exit(0)
sys.exit(2)
'''

FORGE_STUB = '''#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args == ["--version"]:
    print("cryptobom, version 1.1.0"); sys.exit(0)
out = args[args.index("-o") + 1]
doc = {"bomFormat": "CBOM", "specVersion": "1.4-cbom-1.0", "metadata": {"tools": [{"name": "CodeQL", "vendor": "GitHub", "version": "2.27.4"}]},
       "components": [{"type": "crypto-asset", "bom-ref": "algorithm:sha256", "name": "SHA256",
                       "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash", "variant": "SHA256"},
                                            "detectionContext": [{"filePath": "crypto_showcase.py", "lineNumbers": [84, 85, 86, 87, 88]}]}}]}
json.dump(doc, open(out, "w")); sys.exit(0)
'''

# a forge that names one component per SARIF result it was given, to show which SARIF files reached it
FORGE_ECHO_STUB = '''#!/usr/bin/env python3
import json, sys
from pathlib import Path
args = sys.argv[1:]
out = args[args.index("-o") + 1]
names = [r["message"]["text"] for f in sorted(Path(args[1]).glob("*.sarif"))
         for r in json.loads(f.read_text())["runs"][0]["results"]]
json.dump({"bomFormat": "CBOM", "specVersion": "1.4-cbom-1.0", "components": [
    {"type": "crypto-asset", "bom-ref": f"algorithm:{i}", "name": n,
     "cryptoProperties": {"assetType": "algorithm",
                          "detectionContext": [{"filePath": "Main.java", "lineNumbers": [30]}]}}
    for i, n in enumerate(names)]}, open(out, "w"))
'''


def _executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _query(path: Path, qid: str, kind: str, select: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"/**\n * @name {path.stem} (slice)\n * @description Outputs things.\n * @id {qid}\n"
                    f" * @kind {kind}\n * @tags quantum\n *       experimental\n */\n\nimport java\n\n"
                    f"from Element a\n{select}\n")


def test_pipeline_with_stubs(tmp_path, fixtures):
    config = Config.defaults(tmp_path)
    config.data["tools"]["cache_dir"] = str(tmp_path / "cache")
    adapter = make_adapter(load_specs(config)["cryptobom-forge"], config)
    version = ToolVersion.fixed("cryptobom-forge", "cryptobom-forge", "1.1.0", tag="1.1.0", launcher="local")
    version.components["codeql"] = {"source": "bundle", "repo": "https://github.com/github/codeql-action",
                                    "tag": "codeql-bundle-v2.27.5", "version": "2.27.5"}
    # pre-place a fake bundle and a fake venv so install() skips downloads and pip
    root = adapter.codeql_root("2.27.5") / "codeql"
    _executable(root / "codeql", CODEQL_STUB)
    models = root / "qlpacks" / "codeql" / "python-queries" / "1.6.1" / "experimental" / "cryptography" / "inventory"
    models = models / "new_models"
    _query(models / "HashAlgorithms.ql", "py/quantum-readiness/cbom/hash-algorithms", "problem", 'select a, "hash"')
    _executable(adapter.venv_bin(version, "cryptobom"), FORGE_STUB)
    adapter.install(version, tmp_path / "install.log")
    assert version.components["codeql"]["cliVersion"] == "2.27.5"
    assert version.components["queryPacks"] == {"python-queries": "1.6.1"}
    assert "1.1.0" in version.components["forge"]["reportedVersion"]

    case_dir = fixtures / "baseline-mini" / "Python"
    case = Case("Python", "Python", case_dir, case_dir / "ground-truth.json", case_dir / "cbom.cdx.json", "crypto_showcase.py")
    work = tmp_path / "work" / "Python"
    work.mkdir(parents=True)
    res = adapter.run(case, work, version, tmp_path / "raw", tmp_path / "run.log")
    assert res.status == "ok", res.notes
    assert res.output_path.name == "cbom.json" and (tmp_path / "raw" / "crypto.sarif").exists()
    assert res.extra["codeqlLanguage"] == "python" and res.extra["queries"][0].endswith("new_models")
    # only problem queries: the configured directory goes to `database analyze` unchanged, nothing else runs
    assert len(res.command) == 3 and res.command[1][4] == str(models) and res.notes == []
    assert res.extra["sarif"] == [str(tmp_path / "raw" / "crypto.sarif")] and res.extra["tableQueries"] == []
    # a language without inventory queries is reported as unsupported, not failed
    go = Case("Go", "Go", case_dir, case.ground_truth, None, "main.go")
    assert adapter.run(go, work, version, tmp_path / "raw-go", tmp_path / "run.log").status == "unsupported"
    # and the produced IBM-dialect CBOM scores against the ground truth
    from orchestrator.baseline import GroundTruth
    from orchestrator.evaluate.ledger import evaluate_case
    from orchestrator.normalize import read_cbom_file
    ev = evaluate_case(GroundTruth.load(case.ground_truth, "Python"), read_cbom_file(res.output_path), "cryptobom-forge", "1.1.0")
    row = next(r for r in ev.rows if r["assetId"] == "sha-256")
    assert row["detected"] and row["located"]


def _java_setup(tmp_path: Path):
    """A fake bundle whose Java pack looks like experimental/quantum/InventorySlices in CodeQL 2.27."""
    config = Config.defaults(tmp_path)
    config.data["tools"]["cache_dir"] = str(tmp_path / "cache")
    adapter = make_adapter(load_specs(config)["cryptobom-forge"], config)
    version = ToolVersion.fixed("cryptobom-forge", "cryptobom-forge", "1.1.0", tag="1.1.0", launcher="local")
    version.components["codeql"] = {"source": "bundle", "repo": "https://github.com/github/codeql-action",
                                    "tag": "codeql-bundle-v2.27.5", "version": "2.27.5"}
    root = adapter.codeql_root("2.27.5") / "codeql"
    _executable(root / "codeql", CODEQL_STUB)
    pack = root / "qlpacks" / "codeql" / "java-queries" / "1.12.1"
    (pack / "qlpack.yml").parent.mkdir(parents=True)
    (pack / "qlpack.yml").write_text("name: codeql/java-queries\nversion: 1.12.1\n")
    slices = pack / "experimental" / "quantum" / "InventorySlices"
    _query(slices / "KnownCipherAlgorithm.ql", "java/quantum/slices/known-cipher-algorithm", "table", 'select a, "AES"')
    _query(slices / "KnownHashingOperation.ql", "java/quantum/slices/known-hashing-operation", "table", "select a")
    _query(slices / "UnknownOperationAlgorithm.ql", "java/quantum/slices/operation-with-unknown-algorithm", "problem",
           'select a, "Operation with unconfigured algorithm"')
    _query(slices / "PrintGraph.ql", "java/quantum/print-graph", "graph", "select a, a")
    _executable(adapter.venv_bin(version, "cryptobom"), FORGE_ECHO_STUB)
    case_dir = tmp_path / "Java"
    case_dir.mkdir()
    (case_dir / "Main.java").write_text("class Main {}\n")
    case = Case("Java", "Java", case_dir, case_dir / "ground-truth.json", None, "Main.java")
    work = tmp_path / "work" / "Java"
    work.mkdir(parents=True)
    return adapter, version, case, work, slices


def test_table_queries_are_interpreted_as_problems(tmp_path):
    adapter, version, case, work, slices = _java_setup(tmp_path)
    res = adapter.run(case, work, version, tmp_path / "raw", tmp_path / "run.log")
    assert res.status == "ok", res.notes
    create, analyze, run_queries, interpret_ok, interpret_bad, generate = res.command
    # the problem query is analysed on its own; the table and graph queries stay out of `database analyze`
    assert analyze[1:3] == ["database", "analyze"] and str(slices / "UnknownOperationAlgorithm.ql") in analyze
    assert not any(a.endswith(("KnownCipherAlgorithm.ql", "KnownHashingOperation.ql", "PrintGraph.ql"))
                   for a in analyze)
    assert run_queries[1:3] == ["database", "run-queries"]
    assert run_queries[4:6] == [str(slices / "KnownCipherAlgorithm.ql"), str(slices / "KnownHashingOperation.ql")]
    db = Path(run_queries[3])
    assert interpret_ok[1:3] == ["bqrs", "interpret"] and "-t=kind=problem" in interpret_ok
    assert "-t=id=java/quantum/slices/known-cipher-algorithm" in interpret_ok
    assert "-t=name=KnownCipherAlgorithm (slice)" in interpret_ok and "--sarif-add-snippets" in interpret_ok
    assert f"--source-archive={db / 'src.zip'}" in interpret_ok and f"--source-location-prefix={work}" in interpret_ok
    assert interpret_ok[-2:] == ["--", str(db / "results" / "codeql" / "java-queries" / "experimental" / "quantum"
                                            / "InventorySlices" / "KnownCipherAlgorithm.bqrs")]
    assert generate[1] == "generate"
    # both the analysed and the converted results reach the forge
    names = sorted(c["name"] for c in json.loads(res.output_path.read_text())["components"])
    assert names == ["AES", "hashlib.sha256(MESSAGE).digest() UnknownOperationAlgorithm"]
    raw = tmp_path / "raw"
    assert res.extra["sarif"] == [str(raw / "crypto.sarif"),
                                  str(raw / "java-quantum-slices-known-cipher-algorithm.sarif")]
    assert all(Path(p).is_file() for p in res.extra["sarif"])
    assert res.extra["tableQueries"] == ["java/quantum/slices/known-cipher-algorithm",
                                         "java/quantum/slices/known-hashing-operation"]
    # what was skipped, and why, is in the notes; the conversion summary precedes the table queries it skipped
    assert res.notes[0].startswith("java/quantum/print-graph: @kind graph has no SARIF form; skipped")
    assert res.notes[1].startswith("1 of 2 @kind table queries converted to SARIF")
    assert res.notes[2] == ("java/quantum/slices/known-hashing-operation: results cannot be read as a problem "
                            "query's (Expected result pattern(s) are not present for problem query: Expected at "
                            "least 2 columns. [INVALID_RESULT_PATTERNS]); skipped")
    assert len(res.notes) == 3


def test_run_queries_failure_fails_the_run(tmp_path, monkeypatch):
    adapter, version, case, work, _ = _java_setup(tmp_path)
    monkeypatch.setenv("STUB_RUN_QUERIES_FAILS", "1")
    res = adapter.run(case, work, version, tmp_path / "raw", tmp_path / "run.log")
    assert res.status == "failed" and res.output_path is None
    assert [c[2] for c in res.command] == ["create", "analyze", "run-queries"]
    assert "codeql database run-queries failed" in res.notes[-1] and "out of memory" in res.notes[-1]


def test_unlisted_queries_go_to_analyze_as_before(tmp_path, monkeypatch):
    """Without `codeql resolve queries` the directory is analysed as is -- and CodeQL rejects the table queries."""
    adapter, version, case, work, slices = _java_setup(tmp_path)
    monkeypatch.setenv("STUB_RESOLVE_FAILS", "1")
    res = adapter.run(case, work, version, tmp_path / "raw", tmp_path / "run.log")
    assert res.status == "failed"
    assert res.command[1][4] == str(slices)
    assert res.notes[0] == f"codeql resolve queries could not list {slices}; passed to database analyze as is"
    assert "UNSUPPORTED_KIND" in res.notes[-1]


def test_nothing_left_to_run(tmp_path):
    adapter, version, case, work, slices = _java_setup(tmp_path)
    # a directory of graph queries only: refused before a database is built
    _query(slices.parent / "Graphs" / "PrintCBOMGraph.ql", "java/print-cbom-graph", "graph", "select a, a")
    adapter.queries["Java"] = ["experimental/quantum/Graphs"]
    res = adapter.run(case, work, version, tmp_path / "raw", tmp_path / "run.log")
    assert res.status == "failed" and res.command == []
    assert res.notes[-1] == "none of the configured queries has results SARIF can carry"
    # table queries none of which reads as a problem: no SARIF, so the forge is not run
    _query(slices.parent / "Operations" / "KnownHashingOperation.ql", "java/quantum/slices/known-hashing-operation",
           "table", "select a")
    adapter.queries["Java"] = ["experimental/quantum/Operations"]
    res = adapter.run(case, work, version, tmp_path / "raw", tmp_path / "run.log")
    assert res.status == "failed" and [c[2] for c in res.command] == ["create", "run-queries", "interpret"]
    assert res.notes[0] == ("0 of 1 @kind table query converted to SARIF (codeql database run-queries, "
                            "codeql bqrs interpret -t kind=problem)")
    assert res.notes[-1] == "no query results could be written as SARIF"


def test_query_metadata_and_result_locations(tmp_path):
    q = tmp_path / "pack" / "experimental" / "Q.ql"
    _query(q, "java/q", "table", "select a, b")
    meta = query_metadata(q)
    assert (meta["kind"], meta["id"], meta["name"], meta["tags"]) == ("table", "java/q", "Q (slice)", "quantum")
    plain = tmp_path / "Plain.ql"
    plain.write_text("// no QLDoc\nselect 1\n")
    assert query_metadata(plain) == {} and query_metadata(tmp_path / "missing.ql") == {}

    (tmp_path / "pack" / "qlpack.yml").write_text("name: acme/crypto-queries\n")
    db = tmp_path / "db"
    assert results_file(db, q) is None
    stored = db / "results" / "acme" / "crypto-queries" / "experimental" / "Q.bqrs"
    stored.parent.mkdir(parents=True)
    stored.write_text("")
    assert results_file(db, q) == stored
    # stored under another directory name: found by its path inside the pack, unless that is ambiguous
    stored.unlink()
    elsewhere = db / "results" / "acme-crypto" / "experimental" / "Q.bqrs"
    elsewhere.parent.mkdir(parents=True)
    elsewhere.write_text("")
    assert results_file(db, q) == elsewhere
    (db / "results" / "other" / "experimental").mkdir(parents=True)
    (db / "results" / "other" / "experimental" / "Q.bqrs").write_text("")
    assert results_file(db, q) is None

    assert source_archive(db) == (None, None)
    (db / "src.zip").write_bytes(b"")
    (db / "codeql-database.yml").write_text("sourceLocationPrefix: /work/Java\nprimaryLanguage: java\n")
    assert source_archive(db) == (db / "src.zip", "/work/Java")
