"""The Ollama adapter against an in-process stand-in for the Ollama API.

The stand-in's "model" is a handful of regular expressions applied to the numbered listing it is sent,
so the tests see real requests (system prompt, schema, options) and real answers (JSON in
``message.content``) without a model.  One test starts a fake ``ollama serve`` from ``PATH``.
"""
import json
import logging
import re
import shutil
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from orchestrator.baseline import Case, GroundTruth
from orchestrator.config import DEFAULT_CONFIG, Config, default_config_yaml
from orchestrator.evaluate.ledger import evaluate_case
from orchestrator.normalize import read_cbom_file
from orchestrator.tools import load_adapters, load_specs, make_adapter
from orchestrator.tools import ollama as ol

MODEL = "qwen3.5:4b"
DIGEST = "ab" * 32              # /api/tags gives bare hex digests

# what the stand-in "model" recognises on a listing line
RULES = [
    (r"hashlib\.sha256\(", {"assetType": "algorithm", "name": "SHA-256", "primitive": "hash",
                            "parameterSetIdentifier": "256", "cryptoFunctions": ["digest"]}),
    (r"hashlib\.md5\(", {"assetType": "algorithm", "name": "MD5", "primitive": "hash", "cryptoFunctions": ["digest"]}),
    (r"^from cryptography", {"assetType": "library", "name": "cryptography", "purl": "pkg:pypi/cryptography"}),
    (r"AESGCM\(", {"assetType": "algorithm", "name": "AES-GCM", "primitive": "ae", "mode": "gcm"}),
]
HEADER = re.compile(r"^=== (.+) \(lines (\d+)-(\d+) of (\d+)\) ===$")
LINE = re.compile(r"^(\d+)\| (.*)$")


def listing(content: str) -> list:
    """(file, line, code) for every line of a user message's listing."""
    out, current = [], None
    for raw in content.splitlines():
        h = HEADER.match(raw)
        if h:
            current = h.group(1)
            continue
        m = LINE.match(raw)
        if m and current:
            out.append((current, int(m.group(1)), m.group(2)))
    return out


def toy_model(body: dict) -> dict:
    findings = []
    for path, line, code in listing(body["messages"][-1]["content"]):
        for pattern, finding in RULES:
            hit = re.search(pattern, code.strip())
            if hit:
                findings.append({"file": path, "line": line, **finding, "evidence": hit.group(0)})
    return {"findings": findings}


class FakeOllama:
    """/api/version, /api/tags, /api/show, /api/pull and /api/chat, recording every request."""

    def __init__(self, models=None, answer=toy_model, thinking=None, version="0.40.18", vram=None):
        self.models = dict(models if models is not None else {MODEL: {"digest": DIGEST}})
        self.answer = answer
        self.thinking = thinking
        self.version = version
        self.vram = vram            # bytes of the model in GPU memory once loaded; None: all of it
        self.loaded = {}
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, doc):
                data = json.dumps(doc).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                fake.requests.append((self.path, None))
                if self.path == "/api/version":
                    return self._send(200, {"version": fake.version})
                if self.path == "/api/ps":
                    size = 7_000_000_000
                    return self._send(200, {"models": [
                        {"name": n, "model": n, "size": size, "size_vram": size if fake.vram is None else fake.vram,
                         "context_length": 16384} for n in fake.loaded]})
                if self.path == "/api/tags":
                    return self._send(200, {"models": [
                        {"name": n, "model": n, "size": 6_600_000_000, "modified_at": "2026-11-20T10:00:00Z",
                         "details": {"format": "gguf", "family": "qwen35", "parameter_size": "4.7B",
                                     "quantization_level": "Q4_K_M"}, **m} for n, m in fake.models.items()]})
                return self._send(404, {"error": "not found"})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append((self.path, body))
                if self.path == "/api/show":
                    if ol.canonical_tag(body["model"]) not in {ol.canonical_tag(n) for n in fake.models}:
                        return self._send(404, {"error": f"model '{body['model']}' not found"})
                    doc = {"capabilities": ["completion", "vision"] + (["thinking"] if fake.thinking else []),
                           "details": {"family": "qwen35", "parameter_size": "4.7B", "quantization_level": "Q4_K_M"},
                           "model_info": {"general.architecture": "qwen35", "qwen35.context_length": 262144},
                           "license": "Apache License\nVersion 2.0"}
                    if fake.thinking:
                        doc["thinking"] = fake.thinking
                    return self._send(200, doc)
                if self.path == "/api/pull":
                    fake.models[body["model"]] = {"digest": "cd" * 32}
                    return self._send(200, {"status": "success"})
                if self.path == "/api/chat":
                    fake.loaded[body["model"]] = True
                    out = fake.answer(body)
                    if "status" in out:
                        return self._send(out["status"], {"error": out["error"]})
                    if "message" not in out:
                        out = {"message": {"role": "assistant", "content": json.dumps(out)}, "done_reason": "stop"}
                    return self._send(200, {"model": body["model"], "done": True, "prompt_eval_count": 1000,
                                            "eval_count": 200, "total_duration": 2_000_000_000, **out})
                return self._send(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def chats(self) -> list:
        return [b for p, b in self.requests if p == "/api/chat"]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake():
    server = FakeOllama()
    yield server
    server.close()


def adapter_for(tmp_path: Path, url: str, **options):
    config = Config.defaults(tmp_path)
    config.data["tools"]["cache_dir"] = str(tmp_path / "cache")
    spec = load_specs(config)["ollama"]
    spec.options = {**spec.options, "host": url, "serve": "never", **options}
    return make_adapter(spec, config)


def python_case(fixtures, tmp_path) -> tuple:
    src = fixtures / "baseline-mini" / "Python"
    work = tmp_path / "work"
    work.mkdir()
    for name in ("crypto_showcase.py", "requirements.txt"):
        (work / name).write_text((src / name).read_text())
    (work / "README.md").write_text("84 assets: SHA-256 at line 86 ...\n")    # the corpus' answer key
    case = Case("Python", "Python", src, src / "ground-truth.json", src / "cbom.cdx.json", "crypto_showcase.py")
    return case, work


# --------------------------------------------------------------------------- #
# pure functions
# --------------------------------------------------------------------------- #

def test_hosts_tags_and_thinking():
    assert ol.normalize_host("0.0.0.0:11434") == "http://127.0.0.1:11434"
    assert ol.normalize_host("http://gpu-box:8080/") == "http://gpu-box:8080"
    assert ol.normalize_host("[::1]") == "http://[::1]:11434"
    assert ol.is_loopback("http://localhost:11434") and not ol.is_loopback("http://gpu-box:11434")
    assert ol.canonical_tag("qwen3.5") == "qwen3.5:latest"
    assert ol.canonical_tag("registry.ollama.ai/library/qwen3.5:9b") == "qwen3.5:9b"
    assert ol.version_tuple("0.40.18-rc2") == (0, 40, 18)
    # a model without thinking gets no `think` field; a boolean one gets the setting; levels only -> "low"
    assert ol.think_setting(False, {"capabilities": ["completion"]}) == (None, None)
    assert ol.think_setting(False, {"thinking": {"values": [False, True], "default": True}}) == (False, None)
    value, note = ol.think_setting(False, {"thinking": {"values": ["high", "low", "medium"], "default": "medium"}})
    assert value == "low" and "cannot switch thinking off" in note
    assert ol.think_setting("max", {"thinking": {"values": [False, True], "default": True}})[0] is None


def test_server_errors_worth_a_smaller_chunk():
    err = ol.OllamaError
    # the two wordings Ollama 0.40 uses for a prompt that does not fit, with truncate: false
    assert ol.smaller_chunk_may_help(err("POST /api/chat: HTTP 400: request (6038 tokens) exceeds the available "
                                         "context size (4096 tokens), try increasing it", 400))
    assert ol.smaller_chunk_may_help(err("POST /api/chat: HTTP 400: the prompt is longer than the context length "
                                         "currently available to the model; shorten the prompt", 400))
    assert ol.smaller_chunk_may_help(err("POST /api/chat: HTTP 500: prediction aborted, token repeat limit reached", 500))
    assert ol.smaller_chunk_may_help(err("POST /api/chat: timed out"))
    assert not ol.smaller_chunk_may_help(err('POST /api/chat: HTTP 404: model "x" not found, try pulling it first', 404))
    assert not ol.smaller_chunk_may_help(err("POST /api/chat: [Errno 111] Connection refused"))
    spinner = ("\x1b[?2026h\x1b[?25l\x1b[1Gpulling manifest \u280b \x1b[K\x1b[?25h\x1b[?2026l\n"
               'Error: pull model manifest: Get "https://registry.ollama.ai/v2/library/qwen3.5/manifests/9b": Forbidden\n')
    assert ol.cli_error(spinner) == 'pull model manifest: Get "https://registry.ollama.ai/v2/library/qwen3.5/manifests/9b": Forbidden'
    assert ol.cli_error("") == "no output"


def test_files_chunks_and_listing(tmp_path):
    (tmp_path / "README.md").write_text("the answer key\n")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "README.md").write_text("nested readme: scanned\n")
    (tmp_path / "keystore.p12").write_bytes(b"\x30\x82\x00\x01\x00\x00binary")
    (tmp_path / "package-lock.json").write_text("{}\n")
    (tmp_path / "server.pem").write_text("-----BEGIN CERTIFICATE-----\n" + "QUJD" * 16 + "\n=====\n"
                                          "-----END CERTIFICATE-----\n")
    (tmp_path / "long.py").write_text("".join(f"x{i} = {i}\n" for i in range(1, 251)))
    files, skipped = ol.collect_files(tmp_path, ol.DEFAULT_OPTIONS["exclude"], 200000)
    assert [f.path for f in files] == ["docs/README.md", "long.py", "server.pem"]
    assert dict(skipped) == {"README.md": "excluded", "keystore.p12": "binary", "package-lock.json": "excluded"}
    pem = next(f for f in files if f.path == "server.pem")
    assert pem.shown == ["-----BEGIN CERTIFICATE-----", "[base64 data]", "=====", "-----END CERTIFICATE-----"]
    chunks = ol.make_chunks(files, 120, 12)
    # the long file is cut into overlapping windows; small files are packed together
    assert chunks == [(ol.Segment("long.py", 1, 120),), (ol.Segment("long.py", 109, 228),),
                      (ol.Segment("long.py", 217, 250),),
                      (ol.Segment("docs/README.md", 1, 1), ol.Segment("server.pem", 1, 4))]
    by_path = {f.path: f for f in files}
    text = ol.render_listing(chunks[1], by_path)
    assert text.splitlines()[:2] == ["=== long.py (lines 109-228 of 250) ===", "109| x109 = 109"]
    assert ol.render_listing(chunks[3], by_path).splitlines()[2] == "=== server.pem (lines 1-4 of 4) ==="
    # a chunk the model cannot answer is halved: by file when it packs several, else by lines
    assert ol.split_chunk(chunks[0], 20) == ((ol.Segment("long.py", 1, 60),), (ol.Segment("long.py", 61, 120),))
    assert ol.split_chunk(chunks[3], 20) == ((ol.Segment("docs/README.md", 1, 1),), (ol.Segment("server.pem", 1, 4),))
    assert ol.split_chunk((ol.Segment("a", 1, 30),), 20) is None
    # a character budget shortens windows of long lines and keeps packs under it
    wide = ol.SourceFile("wide.py", ["k" * 300] * 50, ["k" * 300] * 50)
    windows = ol.make_chunks([wide], 120, 12, max_chars=3200)
    assert [(c[0].start, c[0].end) for c in windows] == [(1, 10), (9, 18), (17, 26), (25, 34), (33, 42), (41, 50)]
    assert all(len(ol.render_listing(c, {"wide.py": wide})) <= 3200 for c in windows)
    small = [ol.SourceFile(f"s{i}.py", ["v" * 90] * 10, ["v" * 90] * 10) for i in range(3)]
    assert [len(c) for c in ol.make_chunks(small, 120, 12, max_chars=2200)] == [2, 1]


def test_findings_are_cleaned_and_moved_to_their_evidence(tmp_path):
    f = ol.SourceFile("a.py", ["import hashlib", "", "d = hashlib.sha256(m)", "print('MD5')"], [])
    f.shown = list(f.lines)
    chunk = (ol.Segment("a.py", 1, 4),)
    files = {"a.py": f}
    got, why = ol.clean_finding({"file": "a.py", "line": 2, "assetType": "algorithm", "name": "SHA-256",
                                 "evidence": "hashlib.sha256(m)", "primitive": "HASH", "mode": "unknown",
                                 "cryptoFunctions": ["digest", "bogus"], "oid": "not-an-oid", "size": "x"}, chunk, files)
    assert why is None and got == {"file": "a.py", "line": 3, "assetType": "algorithm", "name": "SHA-256",
                                   "evidence": "hashlib.sha256(m)", "primitive": "hash", "cryptoFunctions": ["digest"]}
    assert ol.clean_finding({"file": "a.py", "line": 9, "assetType": "algorithm", "name": "X"}, chunk, files) == \
        (None, "line outside the listing")
    assert ol.clean_finding({"file": "b.py", "line": 1, "assetType": "library", "name": "x"}, chunk, files)[0]["file"] == "a.py"
    assert ol.clean_finding({"file": "a.py", "line": 1, "assetType": "algorithm", "name": "unknown"}, chunk, files)[1] == \
        "no asset type or name"
    assert ol.parse_findings('```json\n{"findings": [{"a": 1}, 2]}\n```') == [{"a": 1}]
    with pytest.raises(ValueError):
        ol.parse_findings('{"findings": [')


def test_cbom_groups_occurrences_and_links_references():
    findings = [
        {"file": "a.py", "line": 4, "assetType": "algorithm", "name": "AES-256-GCM", "primitive": "ae", "mode": "gcm",
         "parameterSetIdentifier": "256", "cryptoFunctions": ["keygen"], "evidence": "generate_key"},
        {"file": "a.py", "line": 6, "assetType": "algorithm", "name": "aes 256 gcm", "primitive": "ae",
         "cryptoFunctions": ["encrypt"]},
        {"file": "a.py", "line": 4, "assetType": "related-crypto-material", "name": "AES key",
         "materialType": "secret-key", "size": 256, "algorithm": "AES-256-GCM"},
        {"file": "a.py", "line": 5, "assetType": "related-crypto-material", "name": "nonce", "materialType": "nonce",
         "size": 96, "algorithm": "ChaCha20"},
        {"file": "pki/c.pem", "line": 1, "assetType": "certificate", "name": "server certificate",
         "subjectName": "CN=api", "signatureAlgorithm": "SHA256withRSA", "subjectPublicKeyAlgorithm": "RSA-2048"},
        {"file": "a.py", "line": 1, "assetType": "library", "name": "cryptography", "purl": "pkg:pypi/cryptography@43.0.1"},
        {"file": "a.py", "line": 2, "assetType": "library", "name": "pyca", "purl": "pkg:pypi/cryptography"},
    ]
    doc = ol.build_cbom(findings, {"type": "application", "name": "ollama", "version": MODEL}, [])
    assert doc == ol.build_cbom(findings, {"type": "application", "name": "ollama", "version": MODEL}, []) | {
        "metadata": doc["metadata"]}           # deterministic apart from the timestamp
    comps = {c["name"]: c for c in doc["components"]}
    aes = comps["AES-256-GCM"]
    assert [o["line"] for o in aes["evidence"]["occurrences"]] == [4, 6]
    assert aes["cryptoProperties"]["algorithmProperties"] == {"primitive": "ae", "parameterSetIdentifier": "256",
                                                               "mode": "gcm", "cryptoFunctions": ["encrypt", "keygen"]}
    assert comps["AES key"]["cryptoProperties"]["relatedCryptoMaterialProperties"] == {
        "type": "secret-key", "size": 256, "algorithmRef": aes["bom-ref"]}
    # an algorithm that is only referenced becomes a component of its own, marked as implied
    chacha = comps["ChaCha20"]
    assert chacha["evidence"]["occurrences"] == [{"location": "a.py", "line": 5}] and chacha["properties"]
    cert = comps["server certificate"]["cryptoProperties"]["certificateProperties"]
    assert cert["signatureAlgorithmRef"] == comps["SHA256withRSA"]["bom-ref"]
    key = next(c for c in doc["components"] if c["bom-ref"] == cert["subjectPublicKeyRef"])
    assert key["name"] == "RSA-2048 public key"
    assert key["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"] == comps["RSA-2048"]["bom-ref"]
    lib = comps["cryptography"]
    assert lib["type"] == "library" and [o["line"] for o in lib["evidence"]["occurrences"]] == [1, 2]


# --------------------------------------------------------------------------- #
# against the stand-in server
# --------------------------------------------------------------------------- #

def test_resolve_install_and_scan(tmp_path, fake, fixtures):
    adapter = adapter_for(tmp_path, fake.url)
    version = adapter.resolve()
    assert (version.version, version.tag, version.source) == (MODEL, MODEL, "ollama")
    assert version.components["ollama"]["version"] == "0.40.18"
    model = version.components["model"]
    assert (model["digest"], model["parameterSize"], model["contextLength"], model["license"]) == (
        DIGEST, "4.7B", 262144, "Apache License")
    assert version.components["prompt"]["sha256"] == adapter.prompt_digest()
    adapter.install(version, tmp_path / "install.log")
    assert not any(p == "/api/pull" for p, _ in fake.requests)

    case, work = python_case(fixtures, tmp_path)
    out = tmp_path / "raw"
    res = adapter.run(case, work, version, out, tmp_path / "case.log")
    assert res.status == "ok", res.notes
    chats = fake.chats()
    # 365 lines in windows of 120 (overlap 12), and requirements.txt on its own; README.md never shown
    assert len(chats) == 5 and all("README" not in c["messages"][1]["content"] for c in chats)
    first = chats[0]
    assert first["model"] == MODEL and first["stream"] is False and "think" not in first
    assert first["truncate"] is False and first["shift"] is False
    assert first["options"] == {"temperature": 0, "seed": 0, "num_ctx": 16384, "num_predict": 8192}
    assert first["messages"][0]["content"] == adapter.system_prompt()
    assert first["format"]["properties"]["findings"]["items"]["properties"]["file"]["enum"] == ["crypto_showcase.py"]
    assert "not shown to the model: README.md (excluded)" in res.notes
    assert res.extra["placement"] == "gpu" and not any("GPU memory" in n or "CPU" in n for n in res.notes)

    doc = json.loads(res.output_path.read_text())
    meta = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert meta["cbom-orchestrator:ollama:digest"] == DIGEST
    assert doc["metadata"]["tools"]["components"][0] == {
        "type": "application", "name": "ollama", "version": MODEL,
        "description": f"Ollama (local LLM): {MODEL} prompted by cbom-orchestrator"}
    transcript = [json.loads(x) for x in (out / "llm-transcript.jsonl").read_text().splitlines()]
    assert transcript[0]["model"] == MODEL and len(transcript) == 6
    # the CBOM scores like any tool's: SHA-256 and MD5 found where the ground truth has them
    gt = GroundTruth.load(case.ground_truth, "Python")
    rows = {r["assetId"]: r for r in evaluate_case(gt, read_cbom_file(res.output_path), "ollama", MODEL).rows}
    assert rows["sha-256"]["detected"] and rows["sha-256"]["located"]
    assert rows["md5"]["detected"] and rows["md5"]["located"]


def test_answers_are_cached_per_model_digest(tmp_path, fake, fixtures):
    adapter = adapter_for(tmp_path, fake.url)
    version = adapter.resolve()
    case, work = python_case(fixtures, tmp_path)
    first = adapter.run(case, work, version, tmp_path / "a", tmp_path / "a.log")
    n = len(fake.chats())
    again = adapter.run(case, work, version, tmp_path / "b", tmp_path / "b.log")
    assert len(fake.chats()) == n and again.extra["cachedRequests"] == again.extra["requests"] == n
    strip = lambda d: {k: v for k, v in d.items() if k != "metadata"}  # noqa: E731
    assert strip(json.loads(first.output_path.read_text())) == strip(json.loads(again.output_path.read_text()))
    # another digest is another model: nothing comes from the cache
    version.components["model"]["digest"] = "sha256:" + "ef" * 32
    adapter.run(case, work, version, tmp_path / "c", tmp_path / "c.log")
    assert len(fake.chats()) == 2 * n


def test_cut_off_answers_are_retried_on_half_the_chunk(tmp_path, fixtures):
    def answer(body):
        lines = listing(body["messages"][-1]["content"])
        if len(lines) > 60:     # too much to answer within num_predict
            return {"message": {"role": "assistant", "content": '{"findings": [{"file": "crypto'}, "done_reason": "length"}
        return toy_model(body)

    fake = FakeOllama(answer=answer)
    try:
        adapter = adapter_for(tmp_path, fake.url, cache=False)
        case, work = python_case(fixtures, tmp_path)
        res = adapter.run(case, work, adapter.resolve(), tmp_path / "raw", tmp_path / "case.log")
        assert res.status == "ok"
        sizes = sorted(len(listing(c["messages"][-1]["content"])) for c in fake.chats())
        assert max(s for s in sizes if s <= 60) == 60 and sizes.count(120) == 3
        transcript = [json.loads(x) for x in (tmp_path / "raw" / "llm-transcript.jsonl").read_text().splitlines()[1:]]
        assert [t["index"] for t in transcript][:3] == ["1", "1.1", "1.2"]
        assert transcript[0]["error"].startswith("unusable answer: the answer was cut off by num_predict")
        names = {c["name"] for c in json.loads(res.output_path.read_text())["components"]}
        assert {"SHA-256", "MD5"} <= names
    finally:
        fake.close()


def test_listings_too_long_for_the_context_are_split(tmp_path, fixtures):
    """With truncate: false the server refuses an over-long prompt (it would otherwise drop its start)."""
    def answer(body):
        lines = listing(body["messages"][-1]["content"])
        if len(lines) > 60:
            return {"status": 400, "error": f"request ({len(lines) * 90} tokens) exceeds the available context "
                                            "size (8192 tokens), try increasing it"}
        if any("hashlib.md5(" in code for _, _, code in lines):
            return {"status": 500, "error": "prediction aborted, token repeat limit reached"}
        return toy_model(body)

    fake = FakeOllama(answer=answer)
    try:
        adapter = adapter_for(tmp_path, fake.url, cache=False)
        case, work = python_case(fixtures, tmp_path)
        res = adapter.run(case, work, adapter.resolve(), tmp_path / "raw", tmp_path / "case.log")
        assert res.status == "ok"
        names = {c["name"] for c in json.loads(res.output_path.read_text())["components"]}
        assert "SHA-256" in names and "MD5" not in names
        # the looping listing was halved down to min_chunk_lines before it was given up
        failed = [n for n in res.notes if n.startswith("failed: ")]
        assert len(failed) == 1 and "token repeat limit" in failed[0], res.notes
        lo, hi = map(int, failed[0].split(": ")[1].split(":")[1].split("-"))
        assert lo <= 100 <= hi and hi - lo + 1 < 40
    finally:
        fake.close()


def test_pulls_a_missing_model_and_refuses_cloud_models(tmp_path, monkeypatch):
    monkeypatch.setattr(ol, "which", lambda name: None)     # no CLI: pull through the API
    fake = FakeOllama(models={})
    try:
        adapter = adapter_for(tmp_path, fake.url)
        version = adapter.resolve()
        assert version.components["model"] == {"name": MODEL, "pulled": False}
        adapter.install(version, tmp_path / "install.log")
        assert ("/api/pull", {"model": MODEL, "stream": False}) in fake.requests
        assert version.components["model"]["digest"] == "cd" * 32
        bad = adapter_for(tmp_path, fake.url, model_digest="sha256:1234")
        with pytest.raises(RuntimeError, match="not the expected 1234"):
            bad.install(bad.resolve(), tmp_path / "install.log")
        fake.models["qwen3-coder:480b-cloud"] = {"digest": "sha256:" + "11" * 32, "remote_host": "https://ollama.com:443"}
        cloud = adapter_for(tmp_path, fake.url, model="qwen3-coder:480b-cloud")
        with pytest.raises(RuntimeError, match="runs on https://ollama.com:443, not on this machine"):
            cloud.install(cloud.resolve(), tmp_path / "install.log")
    finally:
        fake.close()


def test_thinking_models_get_think_and_failures_are_reported(tmp_path, fixtures):
    fake = FakeOllama(thinking={"values": ["low", "medium", "high"], "default": "medium"},
                      answer=lambda body: {"message": {"role": "assistant", "content": "not json at all",
                                                       "thinking": "hmm"}, "done_reason": "stop"})
    try:
        adapter = adapter_for(tmp_path, fake.url, cache=False, min_chunk_lines=200)
        case, work = python_case(fixtures, tmp_path)
        res = adapter.run(case, work, adapter.resolve(), tmp_path / "raw", tmp_path / "case.log")
        assert res.status == "failed" and all(c["think"] == "low" for c in fake.chats())
        assert "the model cannot switch thinking off; it thinks at level 'low'" in res.notes
        assert any(n.startswith("failed: crypto_showcase.py:1-120: unusable answer") for n in res.notes)
        transcript = (tmp_path / "raw" / "llm-transcript.jsonl").read_text()
        assert '"thinking": "hmm"' in transcript
    finally:
        fake.close()


def test_without_a_server(tmp_path, monkeypatch):
    adapter = adapter_for(tmp_path, "http://127.0.0.1:9")      # nothing listens on the discard port
    monkeypatch.setattr(ol, "which", lambda name: None)
    with pytest.raises(ol.OllamaError, match=r"no Ollama server answers at http://127.0.0.1:9 \(.*\); install Ollama"):
        adapter.resolve()
    monkeypatch.setattr(ol, "which", lambda name: "/usr/local/bin/ollama")
    with pytest.raises(ol.OllamaError, match=r"\); start it with `ollama serve`$"):
        adapter.resolve()                                       # serve: never


def test_starts_ollama_serve_when_nothing_answers(tmp_path, monkeypatch):
    """A fake `ollama` on PATH: `serve` runs a tiny version endpoint on $OLLAMA_HOST."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "ollama"
    script.write_text(f"""#!{sys.executable}
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
if sys.argv[1:] == ["--version"]:
    print("ollama version is 0.40.18"); sys.exit(0)
host, port = os.environ["OLLAMA_HOST"].rsplit(":", 1)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        data = json.dumps({{"version": "0.40.18"}} if self.path == "/api/version" else {{"models": []}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
HTTPServer((host, int(port)), H).serve_forever()
""")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}:{__import__('os').environ['PATH']}")
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    adapter = adapter_for(tmp_path, f"http://127.0.0.1:{port}", serve="auto")
    try:
        version = adapter.resolve()
        assert version.components["ollama"] == {"version": "0.40.18", "host": f"http://127.0.0.1:{port}",
                                                "cli": "0.40.18"}
        assert version.notes[-1].startswith(f"started `ollama serve` on 127.0.0.1:{port} for this run")
    finally:
        ol._stop_servers()
    assert all(p.poll() is not None for p in ol._servers.values())


def test_warns_once_when_the_model_is_not_in_gpu_memory(tmp_path, fixtures, caplog):
    fake = FakeOllama(vram=0)
    try:
        adapter = adapter_for(tmp_path, fake.url, cache=False)
        version = adapter.resolve()
        case, work = python_case(fixtures, tmp_path)
        with caplog.at_level(logging.WARNING, logger="orchestrator.tools.ollama"):
            first = adapter.run(case, work, version, tmp_path / "a", tmp_path / "a.log")
            second = adapter.run(case, work, version, tmp_path / "b", tmp_path / "b.log")
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1 and warnings[0].startswith(f"{MODEL} runs on the CPU")
        assert warnings[0].endswith("`orchestrator run --skip-tool ollama` leaves the LLM out of a run")
        assert first.extra["placement"] == second.extra["placement"] == "cpu"
        assert any(n.startswith(f"{MODEL} runs on the CPU") for n in second.notes)
        assert sum(p == "/api/ps" for p, _ in fake.requests) == 1
    finally:
        fake.close()
    assert ol.placement({"size": 10, "size_vram": 4}) == {"where": "split", "size": 10, "vram": 4}
    assert ol.placement_note(MODEL, ol.placement({"size": 10, "size_vram": 4})).startswith(f"only 40% of {MODEL} fits")
    assert ol.placement(None) is None and ol.placement_note(MODEL, {"where": "gpu"}) is None


# --------------------------------------------------------------------------- #
# on by default
# --------------------------------------------------------------------------- #

def test_enabled_by_default_and_easy_to_leave_out(tmp_path, fixtures):
    assert DEFAULT_CONFIG["tools"]["enabled"][-1] == "ollama"
    assert yaml.safe_load(default_config_yaml())["tools"]["enabled"] == DEFAULT_CONFIG["tools"]["enabled"]
    project = yaml.safe_load((Path(__file__).parents[1] / "orchestrator.yaml").read_text())
    assert project["tools"]["enabled"] == DEFAULT_CONFIG["tools"]["enabled"]
    config = Config.defaults(tmp_path)
    assert list(load_adapters(config)) == DEFAULT_CONFIG["tools"]["enabled"]
    assert list(load_adapters(config, skip=["ollama"])) == DEFAULT_CONFIG["tools"]["enabled"][:-1]
    assert list(load_adapters(config, ["ollama", "cdxgen"], skip=["ollama"])) == ["cdxgen"]
    with pytest.raises(KeyError, match="unknown tool 'olama'"):
        load_adapters(config, skip=["olama"])
    from orchestrator.cli import build_parser
    args = build_parser().parse_args(["run", "--skip-tool", "ollama", "--skip-tool", "cdxgen"])
    assert args.skip_tool == ["ollama", "cdxgen"] and args.tool is None

    # through the runner: the oracle pair with one of them left out
    from orchestrator.runner import Runner
    corpus = tmp_path / "corpus"
    shutil.copytree(fixtures / "baseline-mini", corpus)
    cfg = {"baseline": {"repo": str(corpus)}, "results": {"dir": str(tmp_path / "results"), "latest_symlink": False},
           "tools": {"enabled": ["oracle", "oracle-noisy"], "cache_dir": str(tmp_path / "cache"),
                     "dir": str(tmp_path / "tools.d")}}
    (tmp_path / "orchestrator.yaml").write_text(yaml.safe_dump(cfg))
    run_dir = Runner(Config.load(tmp_path / "orchestrator.yaml"), run_id="skip", skip_tools=["oracle-noisy"]).execute()
    manifest = json.loads((run_dir / "manifest.json").read_text())
    assert list(manifest["tools"]) == ["oracle"] and {r["tool"] for r in manifest["runs"]} == {"oracle"}


def test_summary_shows_whole_model_tags(capsys):
    from orchestrator.cli import _print_summary
    row = {"score": 0.5, "recall": 0.4, "precision": 0.9, "completeness": 0.5, "correctness": 0.8, "locality": 0.7,
           "falsePositives": 3}
    doc = {"summary": {"cdxgen": row, "ollama": row},
           "tools": {"cdxgen": {"version": "13.8.0"}, "ollama": {"version": "qwen3-coder:30b"}}}
    _print_summary(doc)
    lines = capsys.readouterr().out.splitlines()
    header, cdx, llm = lines[1], lines[2], lines[3]
    assert llm.startswith("ollama             qwen3-coder:30b  0.500") and cdx.startswith("cdxgen             13.8.0  ")
    assert header.index("score") == cdx.index("0.500") == llm.index("0.500")
