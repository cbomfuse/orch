"""cryptobom-forge needs a CodeQL SARIF file first, so its adapter is a three-step pipeline:

1. ``codeql database create`` on the case workspace (``--build-mode=none`` for Java/C#),
2. ``codeql database analyze`` with the cryptography inventory queries that exist for the language,
3. ``cryptobom generate`` on the SARIF output.

``database analyze`` writes SARIF only for queries of the kinds SARIF can carry and stops with
``Unknown kind "Table". [UNSUPPORTED_KIND]`` at anything else.  The Java inventory queries
(``experimental/quantum/InventorySlices``) are almost all ``@kind table`` -- ``select <node>,
<algorithm name>``, which is the shape of a problem query -- so step 2 sends the table queries through
``codeql database run-queries`` instead and writes their results as SARIF with ``codeql bqrs interpret
-t kind=problem``.  The forge reads only each result's location and code snippet, so it sees them like
any other finding.

Both the forge version (GitHub release of ``santandersecurityresearch/cryptobom-forge``) and the
CodeQL bundle (``github/codeql-action`` ``codeql-bundle-v*`` tags, which ship the CLI *and* the query
packs) are resolved to their newest versions and recorded, because the inventory queries -- not the
forge -- decide what gets detected.

Spec options (``options:`` in the YAML)::

    codeql:
      bundle_repo: https://github.com/github/codeql-action
      bundle_tag_pattern: "^codeql-bundle-v"
      binary: null              # use an existing `codeql` instead of downloading the bundle
      queries:                  # per corpus language, directories inside the language query pack
        Python: [experimental/cryptography/inventory/new_models]
        Java:   [experimental/quantum/InventorySlices]
      build_mode: {Java: none, "C#": none}
      threads: 0
    forge:
      extra_args: []            # appended to `cryptobom generate`
"""
from __future__ import annotations

import glob
import json
import logging
import os
import re
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Optional

import yaml

from .. import github
from ..baseline import Case
from ..process import run_command, which
from .base import ToolAdapter, ToolRunResult, ToolVersion, host_platform

log = logging.getLogger("orchestrator.tools.cryptobom_forge")

CODEQL_LANGUAGES = {"python": "python", "java": "java", "go": "go", "typescript": "javascript", "javascript": "javascript",
                    "c#": "csharp", "csharp": "csharp", "c": "cpp", "c++": "cpp", "cpp": "cpp", "ruby": "ruby",
                    "swift": "swift", "kotlin": "java", "rust": "rust"}

DEFAULT_QUERIES = {
    "Python": ["experimental/cryptography/inventory/new_models"],
    "Java": ["experimental/quantum/InventorySlices"],
}
DEFAULT_BUILD_MODE = {"Java": "none", "C#": "none", "CSharp": "none"}

FORGE_DEPENDENCIES = [
    "click>=8.0.0", "jsonschema>=2.0.0", "pyyaml>=3.10", "requests>=2.3.0",
    "cyclonedx-python-lib @ git+https://github.com/pre-quantum-research/cyclonedx-python-lib.git@cbom",
]

# Query kinds that `codeql database analyze` cannot write as SARIF.  Table queries are evaluated
# separately and their results interpreted as problems; graph queries and queries without a kind
# have no such reading and are skipped with a note.
TABLE_KINDS = frozenset({"table"})
NO_SARIF_KINDS = frozenset({"graph"})

_QLDOC = re.compile(r"/\*\*(.*?)\*/", re.S)
_QLDOC_TAG = re.compile(r"^\s*\*?\s*@([\w.-]+)[ \t]+(\S.*?)\s*$")


def query_metadata(path: Path) -> dict:
    """The ``@tag value`` lines of a query's QLDoc comment (what `codeql resolve metadata` reads), first line only."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    match = _QLDOC.search(text)
    meta: dict = {}
    for line in match.group(1).splitlines() if match else []:
        tag = _QLDOC_TAG.match(line)
        if tag:
            meta.setdefault(tag.group(1), tag.group(2))
    return meta


def _read_yaml(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def results_file(db: Path, query: Path) -> Optional[Path]:
    """Where `codeql database run-queries` left a query's results: ``<db>/results/<pack name>/<path in pack>.bqrs``."""
    rel, pack = Path(query.name).with_suffix(".bqrs"), None
    for parent in query.parents:
        manifest = next((parent / m for m in ("qlpack.yml", "codeql-pack.yml") if (parent / m).is_file()), None)
        if manifest is not None:
            rel, pack = query.relative_to(parent).with_suffix(".bqrs"), _read_yaml(manifest).get("name")
            break
    results = db / "results"
    if pack and (results / str(pack) / rel).is_file():
        return results / str(pack) / rel
    # stored under another directory: found by its path inside the pack, unless that is ambiguous
    found = [p for p in results.rglob(rel.name) if p.as_posix().endswith("/" + rel.as_posix())] \
        if results.is_dir() else []
    return found[0] if len(found) == 1 else None


def source_archive(db: Path) -> tuple[Optional[Path], Optional[str]]:
    """A finalised database's source archive and the source root its locations are relative to."""
    archive = db / "src.zip" if (db / "src.zip").is_file() else db / "src" if (db / "src").is_dir() else None
    prefix = _read_yaml(db / "codeql-database.yml").get("sourceLocationPrefix")
    return archive, (str(prefix) if prefix else None)


class CryptobomForgeAdapter(ToolAdapter):
    def __init__(self, spec, config, docker=None):
        super().__init__(spec, config, docker)
        self.launcher = "local"
        opts = spec.options or {}
        self.codeql_opts: dict = dict(opts.get("codeql") or {})
        self.forge_opts: dict = dict(opts.get("forge") or {})
        self.queries: dict = dict(DEFAULT_QUERIES)
        self.queries.update(self.codeql_opts.get("queries") or {})
        self.build_mode: dict = dict(DEFAULT_BUILD_MODE)
        self.build_mode.update(self.codeql_opts.get("build_mode") or {})

    # ------------------------------------------------------------------ paths
    @property
    def forge_root(self) -> Path:
        return self.cache_dir / "forge"

    def venv_dir(self, version: ToolVersion) -> Path:
        return self.forge_root / version.version / "venv"

    def venv_bin(self, version: ToolVersion, name: str) -> Path:
        sub = "Scripts" if os.name == "nt" else "bin"
        return self.venv_dir(version) / sub / (name + (".exe" if os.name == "nt" else ""))

    def codeql_root(self, bundle_version: str) -> Path:
        return self.cache_dir / "codeql" / bundle_version

    def codeql_binary(self, version: ToolVersion) -> Optional[Path]:
        configured = self.codeql_opts.get("binary")
        if configured:
            p = Path(str(configured)).expanduser()
            found = which(str(p)) if not p.exists() else str(p)
            return Path(found) if found else None
        bundle = (version.components.get("codeql") or {}).get("version")
        if not bundle:
            return None
        root = self.codeql_root(bundle) / "codeql"
        exe = root / ("codeql.exe" if os.name == "nt" else "codeql")
        return exe if exe.exists() else None

    # ------------------------------------------------------------------ version
    def resolve(self, pin: Optional[str] = None) -> ToolVersion:
        pin = pin or self.config.get("tools", "pins", default={}).get(self.spec.id)
        vs = self.spec.versioning or {}
        rv = github.resolve(self.spec.repo, str(vs.get("strategy") or "release"), pin=pin,
                            branch=str(vs.get("branch") or "main"), token=self.config.github_token,
                            api=str(self.config.get("github", "api")))
        tv = ToolVersion.from_resolved(self.spec.id, self.spec.name, rv, "local")
        tv.components["python"] = sys.version.split()[0]
        if self.codeql_opts.get("binary"):
            tv.components["codeql"] = {"source": "configured-binary", "binary": str(self.codeql_opts["binary"])}
        else:
            bundle_repo = str(self.codeql_opts.get("bundle_repo") or "https://github.com/github/codeql-action")
            pattern = str(self.codeql_opts.get("bundle_tag_pattern") or r"^codeql-bundle-v")
            bpin = self.config.get("tools", "pins", default={}).get("codeql") or self.codeql_opts.get("bundle_version")
            brv = github.resolve(bundle_repo, "tag", pin=bpin, token=self.config.github_token,
                                 api=str(self.config.get("github", "api")), tag_pattern=pattern)
            tv.components["codeql"] = {"source": "bundle", "repo": brv.repo, "tag": brv.tag, "version": brv.version,
                                       "commit": brv.commit, "resolvedAt": brv.resolved_at}
        return tv

    # ------------------------------------------------------------------ install
    def install(self, version: ToolVersion, log_path: Optional[Path] = None) -> None:
        self._install_forge(version, log_path)
        self._install_codeql(version, log_path)

    def _install_forge(self, version: ToolVersion, log_path: Optional[Path]) -> None:
        venv = self.venv_dir(version)
        cryptobom = self.venv_bin(version, "cryptobom")
        if cryptobom.exists():
            version.notes.append(f"cryptobom-forge {version.version} already installed in {venv}")
        else:
            venv.parent.mkdir(parents=True, exist_ok=True)
            res = run_command([sys.executable, "-m", "venv", str(venv)], timeout=600, log_path=log_path)
            if not res.ok:
                raise RuntimeError(f"venv creation failed: {res.summary(400)}")
            pip = self.venv_bin(version, "pip")
            steps = [
                [str(pip), "install", "--quiet", "--upgrade", "pip"],
                [str(pip), "install", "--quiet", *FORGE_DEPENDENCIES],
                [str(pip), "install", "--quiet", "--no-deps",
                 f"git+{github.normalize_repo(self.spec.repo)}.git@{version.tag or version.commit}"],
            ]
            for argv in steps:
                res = run_command(argv, timeout=1800, log_path=log_path)
                if not res.ok:
                    shutil.rmtree(venv, ignore_errors=True)
                    raise RuntimeError(f"cryptobom-forge install failed: {' '.join(argv)}\n{res.summary(800)}")
        res = run_command([str(cryptobom), "--version"], timeout=120, log_path=log_path)
        if res.ok:
            version.components["forge"] = {"reportedVersion": (res.stdout or res.stderr).strip()[:100]}

    def _install_codeql(self, version: ToolVersion, log_path: Optional[Path]) -> None:
        info = version.components.get("codeql") or {}
        if info.get("source") == "configured-binary":
            exe = self.codeql_binary(version)
            if exe is None:
                raise RuntimeError(f"configured codeql binary {info.get('binary')} not found")
        else:
            tag, ver = info["tag"], info["version"]
            root = self.codeql_root(ver)
            exe = root / "codeql" / ("codeql.exe" if os.name == "nt" else "codeql")
            if not exe.exists():
                plat = host_platform()
                if plat.endswith("arm64"):
                    version.notes.append(f"no CodeQL bundle for {plat}; trying the x86-64 bundle")
                    plat = plat.replace("-arm64", "64").replace("arm64", "64")
                asset = f"codeql-bundle-{plat}.tar.gz" if plat != "win64" else "codeql-bundle-win64.tar.gz"
                url = github.release_asset_url(info["repo"], tag, asset)
                archive = self.cache_dir / "downloads" / f"{tag}-{asset}"
                if not archive.exists():
                    github.download(url, archive, timeout=3600)
                root.mkdir(parents=True, exist_ok=True)
                log.info("extracting %s to %s", archive, root)
                if archive.suffix == ".zip":
                    with zipfile.ZipFile(archive) as zf:
                        zf.extractall(root)
                else:
                    with tarfile.open(archive) as tf:
                        try:
                            tf.extractall(root, filter="data")
                        except TypeError:  # Python < 3.12
                            tf.extractall(root)
                if not exe.exists():
                    raise RuntimeError(f"CodeQL bundle extracted but {exe} is missing")
        res = run_command([str(exe), "version", "--format=json"], timeout=300, log_path=log_path)
        if res.ok:
            try:
                data = json.loads(res.stdout)
                version.components["codeql"] = {**info, "cliVersion": data.get("version"), "binary": str(exe)}
            except json.JSONDecodeError:
                version.components["codeql"] = {**info, "binary": str(exe)}
        # query pack versions (bundle ships them under qlpacks/codeql/<lang>-queries/<version>)
        packs = {}
        for lang_dir in self._query_pack_dirs(exe):
            packs[lang_dir.parent.name] = lang_dir.name
        if packs:
            version.components["queryPacks"] = packs

    def _query_pack_dirs(self, exe: Path) -> list:
        base = exe.parent / "qlpacks" / "codeql"
        out = []
        if base.is_dir():
            for pack in sorted(base.glob("*-queries")):
                versions = sorted(p for p in pack.iterdir() if p.is_dir())
                if versions:
                    out.append(versions[-1])
        return out

    # ------------------------------------------------------------------ run
    def _codeql_language(self, case: Case) -> Optional[str]:
        entry = self.spec.language_entry(case) or {}
        if entry.get("value"):
            return str(entry["value"])
        return CODEQL_LANGUAGES.get(case.language.lower()) or CODEQL_LANGUAGES.get(case.id.lower())

    def _query_paths(self, exe: Path, case: Case, codeql_lang: str) -> tuple[list, list]:
        """Resolve configured query directories to absolute paths inside the bundle (or pack specifiers)."""
        configured = self.queries.get(case.language) or self.queries.get(case.id) or []
        if not configured:
            return [], []
        notes = []
        pack_root = None
        for d in self._query_pack_dirs(exe):
            if d.parent.name == f"{codeql_lang}-queries":
                pack_root = d
        paths = []
        for q in configured:
            q = str(q)
            if Path(q).is_absolute() and Path(q).exists():
                paths.append(q)
            elif pack_root is not None and (pack_root / q).exists():
                paths.append(str(pack_root / q))
            elif pack_root is None:
                paths.append(f"codeql/{codeql_lang}-queries:{q}")
                notes.append(f"using pack specifier for {q} (no bundle pack directory found)")
            else:
                notes.append(f"query path {q} not found in {pack_root}; skipped")
        return paths, notes

    def _plan_queries(self, exe: Path, paths: list, cwd: Path, env: dict, timeout: float,
                      log_path: Path) -> tuple[list, list, list]:
        """Sort the query paths by how their results become SARIF.

        Returns ``(analyze, tables, notes)``: the arguments for `codeql database analyze` -- a path goes
        in unchanged when all its queries have a kind SARIF carries, otherwise its other query files do --
        and the ``(query file, metadata)`` pairs of the table queries.  A path `codeql resolve queries`
        cannot list goes to `database analyze` as it is, which is what happened before."""
        analyze: list = []
        tables: list = []
        notes: list = []
        for path in paths:
            res = run_command([str(exe), "resolve", "queries", "--format=json", str(path)], cwd=cwd, env=env,
                              timeout=timeout, log_path=log_path)
            listed = None
            if res.ok:
                try:
                    listed = json.loads(res.stdout)
                except ValueError:
                    listed = None
            if not isinstance(listed, list):
                analyze.append(path)
                notes.append(f"codeql resolve queries could not list {path}; passed to database analyze as is")
                continue
            files = [Path(p) for p in listed]
            if not files:
                notes.append(f"no queries in {path}; skipped")
                continue
            meta = {f: query_metadata(f) for f in files}
            table = [f for f in files if meta[f].get("kind") in TABLE_KINDS]
            unusable = [f for f in files if not meta[f].get("kind") or meta[f].get("kind") in NO_SARIF_KINDS]
            for f in unusable:
                notes.append(f"{meta[f].get('id') or f.name}: @kind {meta[f].get('kind') or '(none)'} "
                             f"has no SARIF form; skipped")
            if not table and not unusable:
                analyze.append(path)
            else:
                analyze += [str(f) for f in files if f not in table and f not in unusable]
                tables += [(f, meta[f]) for f in table]
        return analyze, tables, notes

    def _table_sarif(self, exe: Path, db: Path, tables: list, sarif_dir: Path, cwd: Path, env: dict,
                     timeout: float, log_path: Path) -> tuple:
        """Evaluate the table queries and write each one's results to ``sarif_dir`` as a problem query's SARIF.

        Returns ``(failed command result or None, commands, notes, duration)``.  A query whose results do
        not have the shape of a problem (``select <element>, <string>``) is skipped with a note."""
        threads = self.codeql_opts.get("threads", 0)
        res = run_command([str(exe), "database", "run-queries", str(db), *[str(q) for q, _ in tables],
                           f"--threads={threads}"], cwd=cwd, env=env, timeout=timeout, log_path=log_path)
        commands, notes, duration = [res.argv], [], res.duration_seconds
        if not res.ok:
            return res, commands, [f"codeql database run-queries failed: {res.summary(300)}"], duration
        archive, prefix = source_archive(db)
        converted = 0
        for query, meta in tables:
            qid = str(meta.get("id") or query.stem)
            bqrs = results_file(db, query)
            if bqrs is None:
                notes.append(f"{qid}: no results file after codeql database run-queries; skipped")
                continue
            stem = re.sub(r"[^A-Za-z0-9._-]+", "-", qid).strip("-") or "table"
            out, n = sarif_dir / f"{stem}.sarif", 2
            while out.exists() or out.name == "crypto.sarif":
                out, n = sarif_dir / f"{stem}-{n}.sarif", n + 1
            argv = [str(exe), "bqrs", "interpret", "--format=sarif-latest", f"--output={out}", "-t=kind=problem",
                    f"-t=id={qid}"]
            if meta.get("name"):
                argv.append(f"-t=name={meta['name']}")
            if archive is not None and prefix:
                argv += ["--sarif-add-snippets", f"--source-archive={archive}", f"--source-location-prefix={prefix}"]
            argv += ["--", str(bqrs)]
            res = run_command(argv, cwd=cwd, env=env, timeout=timeout, log_path=log_path)
            commands.append(res.argv)
            duration += res.duration_seconds
            if res.ok and out.exists():
                converted += 1
                continue
            out.unlink(missing_ok=True)
            # e.g. "Expected at least 2 columns" for a query that selects only the operation
            reason = next((line.split("Error was:", 1)[1].strip() for line in (res.stderr or "").splitlines()
                           if "Error was:" in line), None) or res.summary(200)
            notes.append(f"{qid}: results cannot be read as a problem query's ({reason}); skipped")
        summary = (f"{converted} of {len(tables)} @kind table quer{'y' if len(tables) == 1 else 'ies'} converted to "
                   f"SARIF (codeql database run-queries, codeql bqrs interpret -t kind=problem)")
        return None, commands, [summary] + notes, duration

    def run(self, case: Case, workdir: Path, version: ToolVersion, out_dir: Path, log_path: Path) -> ToolRunResult:
        if not self.supports(case):
            return ToolRunResult("unsupported", notes=[f"no language entry for {case.language}"])
        codeql_lang = self._codeql_language(case)
        if not codeql_lang:
            return ToolRunResult("unsupported", notes=[f"no CodeQL language for {case.language}"])
        exe = self.codeql_binary(version)
        if exe is None:
            return ToolRunResult("failed", notes=["codeql binary not installed; run `orchestrator tools install cryptobom-forge`"])
        queries, notes = self._query_paths(exe, case, codeql_lang)
        if not queries:
            return ToolRunResult("unsupported", notes=[f"no cryptography inventory queries configured/available for "
                                                      f"{case.language}"] + notes)
        cryptobom = self.venv_bin(version, "cryptobom")
        if not cryptobom.exists():
            return ToolRunResult("failed", notes=["cryptobom-forge venv missing; run `orchestrator tools install cryptobom-forge`"])
        timeout = self.timeout()
        env = {"CODEQL_ALLOW_INSTALLATION_ANYWHERE": "true"}
        analyze_args, tables, plan_notes = self._plan_queries(exe, queries, workdir, env, timeout, log_path)
        notes += plan_notes
        if not analyze_args and not tables:
            return ToolRunResult("failed", log_path=log_path, notes=notes + ["none of the configured queries has "
                                                                             "results SARIF can carry"])

        scratch = workdir.parent / f"{workdir.name}.codeql"
        shutil.rmtree(scratch, ignore_errors=True)
        scratch.mkdir(parents=True, exist_ok=True)
        db = scratch / "db"
        sarif_dir = scratch / "sarif"
        sarif_dir.mkdir()
        commands = []

        create = [str(exe), "database", "create", str(db), f"--language={codeql_lang}", f"--source-root={workdir}",
                  "--overwrite"]
        mode = self.build_mode.get(case.language) or self.build_mode.get(case.id)
        if mode:
            create.append(f"--build-mode={mode}")
        for extra in self.codeql_opts.get("create_args") or []:
            create.append(str(extra))
        res = run_command(create, cwd=workdir, env=env, timeout=timeout, log_path=log_path)
        commands.append(res.argv)
        if not res.ok:
            return ToolRunResult("timeout" if res.timed_out else "failed", None, res.returncode, res.duration_seconds,
                                 Path(res.log_path) if res.log_path else None, commands,
                                 notes + [f"codeql database create failed: {res.summary(300)}"])
        duration = res.duration_seconds

        if analyze_args:
            sarif = sarif_dir / "crypto.sarif"
            analyze = [str(exe), "database", "analyze", str(db), *analyze_args, "--format=sarif-latest",
                       f"--output={sarif}", "--sarif-add-snippets", f"--threads={self.codeql_opts.get('threads', 0)}",
                       "--rerun"]
            for extra in self.codeql_opts.get("analyze_args") or []:
                analyze.append(str(extra))
            res = run_command(analyze, cwd=workdir, env=env, timeout=timeout, log_path=log_path)
            commands.append(res.argv)
            duration += res.duration_seconds
            if not res.ok or not sarif.exists():
                return ToolRunResult("timeout" if res.timed_out else "failed", None, res.returncode, duration,
                                     Path(res.log_path) if res.log_path else None, commands,
                                     notes + [f"codeql database analyze failed: {res.summary(300)}"])
        if tables:
            failed, table_commands, table_notes, table_duration = self._table_sarif(
                exe, db, tables, sarif_dir, workdir, env, timeout, log_path)
            commands += table_commands
            notes += table_notes
            duration += table_duration
            if failed is not None:
                return ToolRunResult("timeout" if failed.timed_out else "failed", None, failed.returncode, duration,
                                     Path(failed.log_path) if failed.log_path else None, commands, notes)
        sarifs = sorted(sarif_dir.glob("*.sarif"))
        if not sarifs:
            return ToolRunResult("failed", None, None, duration, log_path, commands,
                                 notes + ["no query results could be written as SARIF"])
        out_dir.mkdir(parents=True, exist_ok=True)
        for f in sarifs:
            shutil.copy2(f, out_dir / f.name)

        output = workdir / "cbom.json"
        gen = [str(cryptobom), "generate", str(sarif_dir), "-o", str(output), "-n", case.id,
               *[str(a) for a in self.forge_opts.get("extra_args") or []]]
        res = run_command(gen, cwd=workdir, timeout=timeout, log_path=log_path)
        commands.append(res.argv)
        duration += res.duration_seconds
        if not output.exists():
            return ToolRunResult("timeout" if res.timed_out else "failed", None, res.returncode, duration,
                                 Path(res.log_path) if res.log_path else None, commands,
                                 notes + [f"cryptobom generate produced no output: {res.summary(300)}"])
        dest = out_dir / "cbom.json"
        shutil.copy2(output, dest)
        status = "ok"
        try:
            with open(dest, "r", encoding="utf-8") as fh:
                if not (json.load(fh).get("components") or []):
                    status = "empty"
        except (OSError, json.JSONDecodeError) as exc:
            status = "failed"
            notes.append(f"cbom.json is not valid JSON: {exc}")
        if not self.config.get("results", "keep_workspaces"):
            shutil.rmtree(scratch, ignore_errors=True)
        return ToolRunResult(status, dest, res.returncode, duration, Path(res.log_path) if res.log_path else None,
                             commands, notes, {"sarif": [str(out_dir / f.name) for f in sarifs],
                                               "codeqlLanguage": codeql_lang, "queries": queries,
                                               "tableQueries": [str(m.get("id") or q.stem) for q, m in tables]})
