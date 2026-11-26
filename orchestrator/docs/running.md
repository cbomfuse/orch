# Running the benchmark

## Requirements

| Component | Needed for | Notes |
|---|---|---|
| Python ≥ 3.10, `git` | everything | `pip install -e .` installs the only dependency (PyYAML) |
| Docker (or Podman with a `docker` shim) | `cbomkit`, `cdxgen`, `cbomkit-theia` (default launcher) | images are pulled by release tag; set `docker.pull_policy` |
| Node.js ≥ 24 | `cdxgen` with `--launcher local` | installed into `.orchestrator/cache/cdxgen` via npm |
| Go ≥ 1.21 | `cryptoscan`, `cbom-lens` (their only launcher); `cbomkit-theia` with `--launcher local` | built into `.orchestrator/cache/<tool>/<version>` (`go install`; cbom-lens with `go build` from a checkout); `GOTOOLCHAIN=auto` fetches the Go release a tool's `go.mod` requires (1.26.9 for cbom-lens 1.1.1) |
| ~1 GB disk, Python venv | `cryptobom-forge` | the CodeQL bundle (CLI + query packs) is downloaded once into `.orchestrator/cache/cryptobom-forge/codeql/<version>` |
| [Ollama](https://ollama.com/download) ≥ 0.5 and a model | `ollama` | `orchestrator tools install ollama` pulls the model (default `qwen3.5:4b`, 3.4 GB), which a 6 GB GPU such as an RTX 3050 holds with its 16K context; without a GPU it runs on the CPU, much more slowly |
| `GITHUB_TOKEN` (optional) | version resolution | lifts the unauthenticated API limit; without it `git ls-remote` is used, which needs no token |

CBOMkit has no local launcher: its jar depends on packages published on GitHub Packages, so the
release image is the reproducible artefact.

## Commands

```bash
orchestrator init                     # write orchestrator.yaml + tools.d/
orchestrator baseline sync|cases|info
orchestrator tools list|show <tool>|resolve [tool…]|install [tool…] [--pin tool=version] [--launcher …]
orchestrator run [--tool T]… [--skip-tool T]… [--case C]… [--pin tool=version]… [--launcher docker|local]
                 [--offline] [--skip-install] [--run-id ID] [--fail-fast] [--no-evaluate]
                 [--baseline-ref REF] [--baseline-repo URL|PATH]
orchestrator evaluate <run> [--baseline PATH]     # (re)score raw outputs; e.g. after a baseline update
orchestrator report <run> [--format md|json]
orchestrator export twocbom|priors <run> [--out FILE] [--tool T]…
orchestrator reconcile <run> --tool-a A --tool-b B [--category "k=v;k=v"] [--attribute NAME]
                       [--value-a V] [--value-b V] [--json]
orchestrator runs list | runs diff <run1> <run2>
orchestrator normalize <cbom.json> [--verbose]     # see how a file is lifted to the detection model
```

`<run>` is a run id, a run directory, or a `scorecard.json`/`priors.json` path.  `--launcher` switches
only the tools that define that launcher: `cbomkit` stays on Docker, `cryptoscan` and `cbom-lens` stay local.

## Typical sessions

Newest versions of everything, nightly:

```bash
orchestrator -v run            # resolves, pulls/installs, scans 6 cases × 7 tools, evaluates, exports
```

Reproduce a previous run's versions:

```bash
jq '.tools | map_values(.tag // .version)' results/20261105-213000/manifest.json
orchestrator run --pin cbomkit=v2.3.0 --pin cdxgen=v13.6.0 --pin cryptobom-forge=1.1.0 --pin codeql=codeql-bundle-v2.27.4 \
                 --pin cbomkit-theia=v1.1.2 --pin cryptoscan=v1.5.0 --pin cbom-lens=1.1.1 --pin ollama=qwen3.5:4b
```

The baseline changed (new scenario, corrected ground truth): re-score without re-running tools:

```bash
orchestrator baseline sync
orchestrator evaluate 20261105-213000 --baseline .orchestrator/baseline
```

The LLM with another model than `qwen3.5:4b`, and a quick run without it:

```bash
orchestrator run --tool ollama --pin ollama=qwen3.5:9b --run-id llm-qwen9b      # 6.6 GB: a GPU with 8 GB
orchestrator runs diff latest llm-qwen9b           # with the last full run, which used qwen3.5:4b
orchestrator run --skip-tool ollama
```

Only one tool, only Java, keep the workspaces for debugging:

```bash
orchestrator run --tool cbomkit --case Java --run-id cbomkit-java --skip-install   # with results.keep_workspaces: true
```

## How each built-in tool is run

* **cbomkit** — `ghcr.io/cbomkit/cbomkit-action:<version>` with `GITHUB_WORKSPACE=/github/workspace`
  (the case copy), `CBOMKIT_LANGUAGES=<java|python|go|csharp>`, `CBOMKIT_JAVA_REQUIRE_BUILD=false`,
  `CBOMKIT_OUTPUT_DIR=/github/workspace/cbom`; output `cbom/cbom.json`.  TypeScript is not supported
  by the Sonar Cryptography plugin and is recorded as `unsupported`.
* **cdxgen** — `ghcr.io/cyclonedx/cdxgen:<tag>` with
  `-t <python|java|go|js|dotnet> --include-crypto --evidence --deep --spec-version 1.6` (what the
  `cbom` alias sets, pinned to the 1.6 schema so `cryptographic-asset` components validate against
  the corpus' spec version); output `cbom.cdxgen.json`.
* **cryptobom-forge** — CodeQL bundle (CLI + query packs) → `codeql database create`
  (`--build-mode=none` for Java/C#) → `codeql database analyze` with the cryptography inventory
  queries (`experimental/cryptography/inventory/new_models` for Python,
  `experimental/quantum/InventorySlices` for Java; other languages have no inventory queries in the
  CodeQL repository and are `unsupported` until you add a `queries:` entry) → `cryptobom generate`.
  Most Java slices are `@kind table` queries, for which `database analyze` writes no SARIF; the
  adapter runs those with `codeql database run-queries` and writes each one's results as SARIF with
  `codeql bqrs interpret -t kind=problem` (a slice selects a node and its algorithm name, the shape of
  a problem query, and the forge reads only each result's location and snippet).  The two slices that
  select only the operation (`KnownHashingOperation`, `KnownKeyDerivationOperation`) have no such
  reading and are skipped with a note, as are graph queries.  All SARIF files are kept in
  `raw/cryptobom-forge/<case>/` next to the CBOM.
  The forge is installed into a venv from its GitHub tag; its CycloneDX fork is installed over HTTPS
  because the forge's own metadata pins it with a `git+ssh` URL.
* **cbomkit-theia** — `ghcr.io/cbomkit/cbomkit-theia:<version>` (entrypoint `cbomkit-theia`) with
  `dir /src`, `--network none` and `HOME=/tmp`; theia prints the CBOM on stdout, which is saved as
  `cbom.theia.json` (`capture_stdout`).  It scans files, not source code — certificates, keys and
  other secrets (gitleaks rules), OpenSSL TLS configuration — so it runs on every case whatever the
  language, and on the current source-only corpus it can only find embedded key material and credentials.
  Its java.security plugin only re-scores a CBOM given with `--bom` and stays inactive.  CBOMs from the
  image report version `edge`; the manifest's image digest and OCI version label identify the build.
  `--launcher local` builds the release with `go install` (v1.1.0 or later).
* **cryptoscan** — built with `go install github.com/csnp/cryptoscan/cmd/cryptoscan@<commit>` (no
  image is published) with the release binaries' version flag, then
  `cryptoscan scan <case> --format cbom --include-quantum-safe --no-config --output cbom.cryptoscan.json`.
  `--include-quantum-safe` puts back the SHA-2 and AES findings CryptoScan leaves out by default; the
  `cbom` command runs the same scan without them and has no such flag.  `scan` exits 1 when a finding
  is CRITICAL, which `ok_exit_codes: [0, 1]` treats as success.  It is pattern-based and runs on every
  case.  Release 1.5.0 writes TLS findings as `algorithm` components rather than `protocol`, so its
  protocol recall is 0 until a release carries the fix already on its main branch.
* **cbom-lens** — no image is published, and `go install …@<commit>` refuses the module because its
  `go.mod` excludes dependency versions with known CVEs (`go install` rejects `exclude` and `replace`
  directives).  The release is therefore built the way upstream builds it: a shallow `git` checkout of the
  release commit in `.orchestrator/cache/cbom-lens/<version>/src`, then
  `go build -trimpath -ldflags "-s -w -X main.version=<version>" ./cmd/cbom-lens`; a re-run reuses the
  checkout.  It runs as `cbom-lens run --config .orchestrator/cache/cbom-lens/files/cbom-lens.yaml` in
  the case workspace.  The config (`files:` in the spec) asks for a manual one-shot scan of the case
  workspace only (named in `paths`, because cbom-lens reads a missing path list as the config file's
  directory), CBOM 1.6 on stdout (`capture_stdout`) and logs on stderr; containers, ports
  and the registry stay off.  1.6 rather than 1.7 because 1.7 replaces the `…Ref` fields the
  normaliser reads with `relatedCryptographicAssets`.  Like cbomkit-theia it scans files, not source
  code.  CBOM-Lens names itself in `metadata.component`, which the orchestrator accepts as the
  self-reported tool because the name is one of its aliases.

* **ollama** — a local LLM, served by [Ollama](https://ollama.com), as a generator, enabled by
  default (`--skip-tool ollama` leaves it out of a run).  The tool version is the model tag
  (`options.model`, default `qwen3.5:4b`; `--pin ollama=<tag>` scans with another model), and the
  manifest records the model's digest, size and quantisation, the Ollama version, the prompt's hash and
  the decoding settings.  `tools install` runs `ollama pull` (through the API when the CLI is not on
  `PATH` or the server runs on another machine).  When nothing answers on `options.host` (default
  `$OLLAMA_HOST`, else `127.0.0.1:11434`) and `ollama` is on `PATH`, `ollama serve` is started for the
  run and stopped after it (`serve: never` turns that off; the server's log is
  `.orchestrator/cache/ollama/ollama-serve.log`).
  Each text file of the case workspace is shown to the model as a numbered listing, with the
  instructions in `orchestrator/data/ollama/system-prompt.md`, and its answer is constrained to a JSON
  schema (Ollama's structured outputs) whose enumerations are CycloneDX 1.6's: asset types, primitives,
  crypto functions, material and protocol types.  A request holds up to 120 lines (`chunk_lines`) and
  as many characters as `num_ctx` leaves after `num_predict` (`chunk_chars`); long files are cut into
  overlapping windows and small ones packed together.  The case's own `README` is left out because the
  corpus documents the ground truth in it, binary files (keystores, DER) are skipped, and base64 inside
  PEM armour is shown as `[base64 data]`.  Requests run at temperature 0 with a fixed seed and thinking
  off (`think`; gpt-oss cannot switch it off and gets level `low`), and with Ollama's `truncate` and
  `shift` off, so a listing too long for the context is refused rather than losing its beginning (the
  instructions) and is retried in two halves, like an answer cut off at `num_predict` or one that is
  not valid JSON.  A finding names a file of its listing (the schema allows no other) and a line, which
  its quoted evidence corrects by up to three lines; findings become one component per asset with an
  occurrence per line, `…Ref` links between them, and components that only a reference implies (a
  certificate's signature algorithm) carry `cbom-orchestrator:ollama:implied`.  Every request and
  answer is kept in `raw/ollama/<case>/llm-transcript.jsonl`.  Answers are cached under the hash of the
  request and the model digest (`.orchestrator/cache/ollama/responses`), so a re-run with the same model,
  prompt and settings repeats them (`cache: false` asks again).  Models that run on ollama.com (cloud
  tags) are refused unless `allow_remote` is set, since the code would leave the machine.  To compare
  models, copy the spec to `tools.d/` under another id (`ollama-gpt-oss`, with `options.model:
  gpt-oss:20b` and `twocbom.aliases` of its own): each model is then a tool of its own in the scorecard
  and in 2CBOM's `tools.json`, where the LLM is exported as `static-source`.
  The default model, Qwen3.5 4B, is Apache-2.0, has a 256K context and takes 3.4 GB at Q4_K_M.
  Qwen3.5 keeps keys and values in one layer of four, so the 16K context adds about 0.5 GB and the
  model runs wholly on a 6 GB GPU such as an RTX 3050.  With 8 GB or more, `qwen3.5:9b` (6.6 GB) reads
  code better; on a 6 GB card it spills onto the CPU and is several times slower.  With 24 GB,
  `qwen3.6:35b` (a mixture of experts with 3B active parameters) or `qwen3-coder:30b` are stronger
  choices.  Expect tens of minutes for the corpus on a GPU and hours on a CPU; `timeout_seconds` is
  4 hours a case.  After the first fresh answer the run asks Ollama where the model sits
  (`/api/ps`) and warns once when it is not wholly in GPU memory; the manifest records it as
  `placement` (`gpu`, `split` or `cpu`).  Because answers are cached, a later run on an unchanged
  corpus takes seconds, and a run that was cut short resumes where it stopped.

Edit `orchestrator/data/tools/<tool>.yaml` (or override it in `tools.d/`) to change flags, images or
queries; `orchestrator tools show <tool>` prints the effective spec.

## Configuration reference

`orchestrator init` writes a fully commented `orchestrator.yaml`; the defaults are in
`orchestrator/config.py`.  Relative paths are resolved against the directory containing the file.

## Troubleshooting

* **`docker pull … unavailable`** — the release tag has no image yet (a tag was pushed before the
  image build finished).  `fallback_tag` in the spec (`edge`/`latest`) is used automatically and
  noted in the manifest; pin to the previous version if you need exact reproducibility.
* **Root-owned output files** — containers run with `--user $(id -u):$(id -g)` by default
  (`docker.user: current`).  Set `docker.user: image` if an image refuses to run unprivileged.
* **GitHub API rate limit** — resolution falls back to `git ls-remote`; set `GITHUB_TOKEN` to use
  release metadata (pre-releases are excluded either way unless `github.allow_prerelease`).
* **CodeQL `database create` fails for Java/C#** — buildless extraction needs a recent CodeQL
  (≥ 2.16 for Java, ≥ 2.17 for C#); the bundle resolver always picks the newest.  For Go the
  extractor needs a Go toolchain on `PATH`.
* **cryptobom-forge fails with `Unknown kind "Table". [UNSUPPORTED_KIND]`** — a table query reached
  `codeql database analyze`.  That happens only when `codeql resolve queries` could not list a
  configured query path (the run's notes say so, and the log has its output): the path is then passed
  to `database analyze` unchanged.  A path written as a pack specifier needs the pack installed.
* **A tool produced output but the run is `failed`** — see `logs/<tool>/<case>.log`; a non-JSON file
  or a missing output path are the usual causes.  `orchestrator normalize <file>` shows how a file is
  interpreted.
* **A tool scores 0 although it should find something** — look under the summary table: runs that left
  no usable CBOM (a crash, no output, a timeout, a failed install) are listed there with their log, and
  they are not scored unless `scoring.treat_failed_as_zero` is set.  A tool that crashed on its only
  meaningful case therefore shows the scores of the cases where it found nothing.
* **`cbomkit-theia` is `failed` with "the tool wrote nothing to stdout"** — theia logs `Could not scan
  dir` and still exits 0; the reason is in the stderr part of `logs/cbomkit-theia/<case>.log`.  A
  `panic: runtime error: invalid memory address or nil pointer dereference` from `parsePKCS7FromPath`
  (exit 2) means a DER-encoded `.p7b`/`.p7c` file: theia 1.1.2 reads PKCS#7 only PEM-armoured, and the
  panic ends the whole scan.  The baseline's `Artifacts` case ships its bundle as PEM for that reason.
* **`cbom-lens` is `timeout`** — in 1.1.1 a scan that fails leaves `cbom-lens run` waiting rather than
  exiting (manual mode returns only upload errors), so the orchestrator stops it after
  `timeout_seconds` (300).  `logs/cbom-lens/<case>.log` has the `scan have failed` line and its reason.
* **`orchestrator run` takes hours** — the LLM is on the CPU (the run printed `WARNING … runs on the
  CPU …`) or only partly in GPU memory.  `--skip-tool ollama` leaves it out; otherwise a GPU, a smaller
  model (`--pin ollama=qwen3.5:2b`, 2.7 GB), or patience: the answers are cached for the next run.
* **`ollama` is `failed` with "no Ollama server answers"** — install Ollama, start `ollama serve`, or
  point `options.host` / `OLLAMA_HOST` at a running server.  With `serve: auto` the orchestrator starts
  `ollama serve` itself when the CLI is on `PATH`.
* **`ollama` notes say `failed: <file>:<lines>: … context length …`** — the listing did not fit
  `num_ctx` even after it was halved down to `min_chunk_lines`; raise `num_ctx` (it costs memory) or
  lower `chunk_chars`.  `… cut off by num_predict …` in the transcript is the same for the answer.
* **The LLM's results changed although its version did not** — cached answers repeat exactly; fresh
  ones depend, even at temperature 0, on the model digest (a re-pulled tag can change it), the Ollama
  version, the hardware and `parallel`.  Pin `options.model_digest` to fail on a changed model.
* **A language directory is missing from the run** — `baseline.include_cases`/`exclude_cases`, or
  the directory has no `ground-truth.json`.
* **cdxgen, CBOMkit and cryptobom-forge are `unsupported` on `Artifacts`** — that case holds
  certificates, keys, keystores and configuration files, not a program; only tools whose `languages`
  include `"*"` (cbomkit-theia, CryptoScan, CBOM-Lens) or `Artifacts` scan it.  Run it alone with
  `--case Artifacts`.
