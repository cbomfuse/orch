"""A local LLM, served by Ollama, used as a CBOM generator.

The model reads each case the way a scanner would.  Every text file of the case workspace (source code,
build files, configuration, PEM files) is shown to it as a numbered listing, a chunk at a time, with
instructions to list the cryptographic assets in it (``data/ollama/system-prompt.md``).  The answer is
constrained to a JSON schema (Ollama's structured outputs), so a model cannot drift into prose, and the
findings are assembled into a CycloneDX 1.6 CBOM like the other tools write: one component per asset with
an occurrence for every line it was reported on.

* **Ollama.**  ``ollama pull`` installs the model; the scans use Ollama's HTTP API (what ``ollama run``
  itself talks to), because only the API takes a JSON schema, a seed and a temperature per request.  When
  no server answers on a local address and ``ollama`` is on ``PATH``, ``ollama serve`` is started for the
  duration of the run.  Models that run on ollama.com (``remote_host`` in ``ollama list``) are refused
  unless ``allow_remote`` is set: the point is to keep the code on this machine.
* **Version.**  The model tag is the tool version (``--pin ollama=qwen3.6:35b`` changes it); the model
  digest, the Ollama version, the prompt's hash and every decoding setting are recorded in the manifest
  and in the CBOM's metadata.
* **Reproducibility.**  Temperature 0 and a fixed seed; answers are cached in the tool's cache directory
  under the hash of the request and the model digest, so a re-run with the same model, prompt and
  settings repeats the earlier answers instead of recomputing them.  Every request and answer is kept in
  ``raw/<tool>/<case>/llm-transcript.jsonl``.
* **What the model sees.**  Text files only (binary keystores and DER files are skipped), base64 inside
  PEM armour replaced by a placeholder (a model cannot decode it, and it costs tokens), the case's
  ``README`` left out (in the corpus it documents the ground truth).  Long files are cut into overlapping
  windows, small files are packed together.  An answer that is cut off or not valid JSON is retried on
  the two halves of its chunk.
* **Lines.**  A finding names a file of its chunk (the schema allows no other) and a listing line; the
  quoted evidence moves it to the nearby line that contains it when the model miscounts, and findings
  outside the listing are dropped.

Spec options (``options:`` in ``data/tools/ollama.yaml``; override them in ``tools.d/ollama.yaml``) are
listed in :data:`DEFAULT_OPTIONS`.
"""
from __future__ import annotations

import atexit
import dataclasses
import hashlib
import ipaddress
import json
import logging
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from fnmatch import fnmatch
from importlib import resources
from pathlib import Path
from typing import Any, Optional

from ..baseline import Case
from ..github import now_iso
from ..process import run_command, which
from .base import ToolAdapter, ToolRunResult, ToolVersion

log = logging.getLogger("orchestrator.tools.ollama")

DEFAULT_MODEL = "qwen3.5:4b"          # 3.4 GB: runs wholly on a 6 GB GPU (RTX 3050)
DEFAULT_HOST = "http://127.0.0.1:11434"
PROMPT_VERSION = "1"
MIN_SERVER = (0, 5, 0)          # JSON-schema structured outputs

DEFAULT_OPTIONS: dict = {
    "model": DEFAULT_MODEL,     # any tag `ollama pull` accepts; --pin <tool>=<tag> overrides
    "model_digest": None,       # expected digest (prefix); a different one fails the install
    "host": None,               # default: $OLLAMA_HOST, else http://127.0.0.1:11434
    "serve": "auto",            # auto: start `ollama serve` when no local server answers; never
    "pull": True,               # pull a missing model during install
    "allow_remote": False,      # allow ollama.com cloud models (the code leaves the machine)
    "think": False,             # false | true | a level the model lists (gpt-oss: low/medium/high)
    "temperature": 0,
    "seed": 0,
    "num_ctx": 16384,           # context window per request (prompt + listing + answer)
    "num_predict": 8192,        # answer budget; an answer cut off here is retried on half the chunk
    "keep_alive": "30m",
    "parallel": 1,              # concurrent requests (needs OLLAMA_NUM_PARALLEL > 1 on the server)
    "request_timeout": 1800,    # seconds per request
    "pull_timeout": 7200,
    "chunk_lines": 120,         # lines per request; longer files are cut into windows
    "chunk_chars": None,        # listing characters per request; default: what num_ctx - num_predict leaves
                                # for it at ~3 characters a token
    "overlap_lines": 12,
    "min_chunk_lines": 20,      # smallest window a failed request is split into
    "max_file_bytes": 200000,
    "max_line_chars": 400,
    "elide_base64": True,
    "exclude": ["README*", "*package-lock.json", "*yarn.lock", "*pnpm-lock.yaml", "*go.sum", "*Cargo.lock",
                "*poetry.lock", "*.min.js"],   # fnmatch on case-relative paths (`*` crosses directories)
    "cache": True,
    "prompt_file": None,        # replaces data/ollama/system-prompt.md
}

# CycloneDX 1.6 vocabularies the answers are constrained to
ASSET_TYPES = ["algorithm", "related-crypto-material", "certificate", "protocol", "library"]
PRIMITIVES = ["drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree",
              "kem", "ae", "combiner", "other"]
FUNCTIONS = ["generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify",
             "encapsulate", "decapsulate", "other"]
MATERIAL_TYPES = ["private-key", "public-key", "secret-key", "key", "ciphertext", "signature", "digest",
                  "initialization-vector", "nonce", "seed", "salt", "shared-secret", "tag", "additional-data",
                  "password", "credential", "token", "other"]
PROTOCOL_TYPES = ["tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other"]
STRING_FIELDS = ("parameterSetIdentifier", "mode", "padding", "curve", "oid", "algorithm", "subjectName", "issuerName",
                 "notValidBefore", "notValidAfter", "signatureAlgorithm", "subjectPublicKeyAlgorithm",
                 "certificateFormat", "version", "purl")
INT_FIELDS = ("classicalSecurityLevel", "nistQuantumSecurityLevel", "size")
ENUM_FIELDS = {"primitive": PRIMITIVES, "materialType": MATERIAL_TYPES, "protocolType": PROTOCOL_TYPES}
SNAP_LINES = 3                  # how far evidence may move a finding
CHARS_PER_TOKEN = 3             # conservative for source code; a listing that still does not fit is split
_EMPTY = {"", "unknown", "none", "null", "n/a", "na", "-"}
_B64_LINE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")
_OID = re.compile(r"^[0-2](\.\d+)+$")


class OllamaError(RuntimeError):
    """No Ollama server answers, or it refused a request (``status``: the HTTP status, if any)."""

    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


def smaller_chunk_may_help(exc: OllamaError) -> Optional[str]:
    """Why a failed request is worth retrying on half its chunk, or None."""
    text = str(exc).lower()
    if exc.status is None and "timed out" in text:
        return "timed out"
    if exc.status == 400 and re.search(r"context (length|size|window)", text):
        # truncate: false; the wording depends on where the server notices ("request (N tokens) exceeds the
        # available context size", "the prompt is longer than the context length currently available")
        return "the listing does not fit num_ctx"
    if "repeat limit" in text:                             # the server stopped a model stuck in a loop
        return "the model repeated itself"
    return None


# --------------------------------------------------------------------------- #
# Ollama
# --------------------------------------------------------------------------- #

def normalize_host(value: Optional[str] = None) -> str:
    """``OLLAMA_HOST``-style address -> base URL (``0.0.0.0:11434`` -> ``http://127.0.0.1:11434``)."""
    raw = str(value or os.environ.get("OLLAMA_HOST") or DEFAULT_HOST).strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urllib.parse.urlsplit(raw)
    host = parts.hostname or "127.0.0.1"
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    port = parts.port or (443 if parts.scheme == "https" else 11434)
    netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return urllib.parse.urlunsplit((parts.scheme or "http", netloc, parts.path.rstrip("/"), "", ""))


def is_loopback(url: str) -> bool:
    host = urllib.parse.urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def version_tuple(v: str) -> tuple:
    nums = re.findall(r"\d+", str(v).split("-", 1)[0])[:3]
    return tuple(int(n) for n in nums) + (0,) * (3 - len(nums))


class OllamaClient:
    """The few endpoints of the Ollama API the adapter needs (stdlib only)."""

    def __init__(self, host: str, timeout: float = 60):
        self.host = host
        self.timeout = timeout
        # a proxy configured for the internet must not see requests to a local server
        self._opener = urllib.request.build_opener(*([urllib.request.ProxyHandler({})] if self.is_local else []))

    @property
    def is_local(self) -> bool:
        return is_loopback(self.host)

    @property
    def netloc(self) -> str:
        return urllib.parse.urlsplit(self.host).netloc

    def call(self, method: str, path: str, body: Optional[dict] = None, timeout: Optional[float] = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.host + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"} if data is not None else {})
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            try:
                detail = json.loads(detail).get("error") or detail
            except (ValueError, AttributeError):
                pass
            raise OllamaError(f"{method} {path}: HTTP {exc.code}: {str(detail).strip()[:300]}", exc.code) from None
        except (urllib.error.URLError, OSError) as exc:
            raise OllamaError(f"{method} {path}: {getattr(exc, 'reason', None) or exc}") from None
        try:
            doc = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            raise OllamaError(f"{method} {path}: answer is not JSON: {raw[:200]!r}") from None
        return doc if isinstance(doc, dict) else {"value": doc}

    def version(self) -> str:
        return str(self.call("GET", "/api/version").get("version") or "")

    def models(self) -> list:
        return [m for m in self.call("GET", "/api/tags").get("models") or [] if isinstance(m, dict)]

    def show(self, model: str) -> dict:
        return self.call("POST", "/api/show", {"model": model})

    def pull(self, model: str, timeout: float) -> dict:
        return self.call("POST", "/api/pull", {"model": model, "stream": False}, timeout=timeout)

    def chat(self, body: dict, timeout: float) -> dict:
        return self.call("POST", "/api/chat", body, timeout=timeout)

    def running(self) -> list:
        """The loaded models (``/api/ps``), with ``size`` and ``size_vram`` in bytes."""
        return [m for m in self.call("GET", "/api/ps").get("models") or [] if isinstance(m, dict)]


_servers: dict = {}
_servers_lock = threading.Lock()


def _stop_servers() -> None:
    for proc in list(_servers.values()):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()


def ensure_server(client: OllamaClient, serve: str, log_dir: Path, wait: float = 60) -> tuple:
    """``(server version, note)``.  Starts ``ollama serve`` for this process when nothing answers on a
    local address, ``serve`` is ``auto`` and ``ollama`` is on ``PATH``; it is stopped when the process exits."""
    try:
        return client.version(), None
    except OllamaError as exc:
        first = exc
    exe = which("ollama")
    if str(serve).lower() != "auto" or not client.is_local or exe is None:
        hint = ("install Ollama (https://ollama.com/download), or point options.host / OLLAMA_HOST at a server"
                if exe is None and client.is_local else
                "start it with `ollama serve`" if client.is_local else "check options.host / OLLAMA_HOST")
        raise OllamaError(f"no Ollama server answers at {client.host} ({first}); {hint}")
    log_path = Path(log_dir) / "ollama-serve.log"
    with _servers_lock:
        proc = _servers.get(client.host)
        if proc is None or proc.poll() is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            sink = open(log_path, "ab")
            proc = subprocess.Popen([exe, "serve"], env={**os.environ, "OLLAMA_HOST": client.netloc},
                                    stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT)
            sink.close()     # the child keeps its own descriptor
            if not _servers:
                atexit.register(_stop_servers)
            _servers[client.host] = proc
    deadline = time.monotonic() + wait
    while True:
        try:
            return client.version(), f"started `ollama serve` on {client.netloc} for this run (log: {log_path})"
        except OllamaError as exc:
            if proc.poll() is not None:
                raise OllamaError(f"`ollama serve` exited with {proc.returncode}; see {log_path}") from None
            if time.monotonic() > deadline:
                raise OllamaError(f"`ollama serve` did not answer within {wait:.0f}s ({exc}); see {log_path}") from None
            time.sleep(0.5)


_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\r")


def cli_error(output: str) -> str:
    """The error in ``ollama`` CLI output, without its progress spinner."""
    lines = [x.strip() for x in _ANSI.sub("\n", output or "").splitlines() if x.strip()]
    errors = [x for x in lines if x.lower().startswith("error")]
    return (errors[-1].split(":", 1)[-1].strip() if errors else lines[-1] if lines else "no output")[:400]


def canonical_tag(tag: str) -> str:
    t = str(tag).strip()
    for prefix in ("registry.ollama.ai/library/", "library/"):
        if t.startswith(prefix):
            t = t[len(prefix):]
    return t if ":" in t.rsplit("/", 1)[-1] else t + ":latest"


def placement(entry: Optional[dict]) -> Optional[dict]:
    """Where a loaded model sits, from its ``/api/ps`` entry: ``gpu``, ``cpu`` or ``split`` between them."""
    size = int((entry or {}).get("size") or 0)
    if not size:
        return None
    vram = int(entry.get("size_vram") or 0)
    return {"where": "gpu" if vram >= size else "cpu" if vram == 0 else "split", "size": size, "vram": vram}


def placement_note(model: str, where: dict) -> Optional[str]:
    if where.get("where") == "cpu":
        return f"{model} runs on the CPU (Ollama reports no GPU memory in use), so a case can take an hour or more"
    if where.get("where") == "split":
        return (f"only {100 * where['vram'] // where['size']}% of {model} fits in GPU memory; the rest runs on the "
                "CPU, which slows every request")
    return None


def find_model(models: list, tag: str) -> Optional[dict]:
    want = canonical_tag(tag)
    return next((m for m in models if canonical_tag(m.get("name") or m.get("model") or "") == want), None)


def think_setting(configured: Any, model: dict) -> tuple:
    """``(value to send or None, note)`` for the request's ``think`` field, from what the model accepts."""
    thinking = model.get("thinking") or {}
    values = thinking.get("values")
    if not isinstance(values, list):
        values = [False, True] if "thinking" in (model.get("capabilities") or []) else [False]
    if not values or values == [False]:
        return None, None                       # not a thinking model: leave the field out
    if any(v is configured or (isinstance(v, str) and v == configured) for v in values):
        return configured, None
    levels = [v for v in values if isinstance(v, str)]
    if configured is False and levels:
        low = "low" if "low" in levels else levels[0]
        return low, f"the model cannot switch thinking off; it thinks at level {low!r}"
    return None, f"think={configured!r} is not among {values}; the model default {thinking.get('default')!r} applies"


# --------------------------------------------------------------------------- #
# what the model reads
# --------------------------------------------------------------------------- #

@dataclass
class SourceFile:
    path: str                  # case-relative, POSIX
    lines: list                # as on disk
    shown: list                # as in the listing


@dataclass(frozen=True)
class Segment:
    file: str
    start: int                 # 1-based, inclusive
    end: int


def shown_lines(lines: list, elide_base64: bool = True, max_chars: int = 400) -> list:
    out, armour = [], False
    for line in lines:
        s = line.strip()
        if s.startswith("-----BEGIN ") and s.endswith("-----"):
            armour = True
        elif s.startswith("-----END ") and s.endswith("-----"):
            armour = False
        elif elide_base64 and armour and _B64_LINE.match(s):
            out.append("[base64 data]")
            continue
        out.append(line if len(line) <= max_chars else line[:max_chars] + " [...]")
    return out


def collect_files(root: Path, exclude: list, max_bytes: int, elide_base64: bool = True,
                  max_chars: int = 400) -> tuple:
    """``(text files, [(path, reason) skipped])`` under ``root``."""
    files, skipped = [], []
    for p in sorted(Path(root).rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        if any(fnmatch(rel, pat) for pat in exclude or []):
            skipped.append((rel, "excluded"))
            continue
        size = p.stat().st_size
        if size == 0:
            continue
        if size > max_bytes:
            skipped.append((rel, f"larger than {max_bytes} bytes"))
            continue
        raw = p.read_bytes()
        if b"\0" in raw[:8192]:
            skipped.append((rel, "binary"))
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
            if text.count("�") > max(8, len(text) // 100):
                skipped.append((rel, "binary"))
                continue
        lines = text.splitlines()
        files.append(SourceFile(rel, lines, shown_lines(lines, elide_base64, max_chars)))
    return files, skipped


def _line_cost(f: SourceFile, n: int) -> int:
    return len(str(n)) + 3 + len(f.shown[n - 1])          # "N| " + text + newline, as in render_listing


def make_chunks(files: list, chunk_lines: int, overlap: int, max_chars: Optional[int] = None) -> list:
    """One request's worth of listing each: long files in overlapping windows, small files packed together.
    A chunk holds at most ``chunk_lines`` lines and, given ``max_chars``, at most that many characters."""
    chunk_lines = max(1, int(chunk_lines))
    overlap = max(0, min(int(overlap), chunk_lines - 1))
    budget = int(max_chars) if max_chars else None
    chunks, pack, used_lines, used_chars = [], [], 0, 0
    for f in files:
        n = len(f.lines)
        if n == 0:
            continue
        header = len(f.path) + 48
        size = header + sum(_line_cost(f, i) for i in range(1, n + 1))
        if n > chunk_lines or (budget is not None and size > budget):
            start = 1
            while True:
                end, chars = start, header + _line_cost(f, start)
                while (end < n and end - start + 1 < chunk_lines
                       and (budget is None or chars + _line_cost(f, end + 1) <= budget)):
                    end += 1
                    chars += _line_cost(f, end)
                chunks.append((Segment(f.path, start, end),))
                if end >= n:
                    break
                start = max(start + 1, end - min(overlap, (end - start + 1) // 4) + 1)
            continue
        if pack and (used_lines + n > chunk_lines or (budget is not None and used_chars + size > budget)):
            chunks.append(tuple(pack))
            pack, used_lines, used_chars = [], 0, 0
        pack.append(Segment(f.path, 1, n))
        used_lines += n
        used_chars += size
    if pack:
        chunks.append(tuple(pack))
    return chunks


def split_chunk(chunk: tuple, min_lines: int) -> Optional[tuple]:
    if len(chunk) > 1:
        mid = len(chunk) // 2
        return chunk[:mid], chunk[mid:]
    seg = chunk[0]
    n = seg.end - seg.start + 1
    if n < 2 * max(1, min_lines):
        return None
    mid = seg.start + n // 2
    return (Segment(seg.file, seg.start, mid - 1),), (Segment(seg.file, mid, seg.end),)


def render_listing(chunk: tuple, files: dict) -> str:
    parts = []
    for seg in chunk:
        f = files[seg.file]
        parts.append(f"=== {seg.file} (lines {seg.start}-{seg.end} of {len(f.lines)}) ===")
        parts += [f"{n}| {f.shown[n - 1]}" for n in range(seg.start, seg.end + 1)]
    return "\n".join(parts)


def user_message(chunk: tuple, files: dict) -> str:
    return ("List the cryptographic assets in this listing as JSON.\n\n" + render_listing(chunk, files))


def finding_schema(paths: list) -> dict:
    s, i = {"type": "string"}, {"type": "integer"}
    props = {
        "file": {"type": "string", "enum": list(paths)}, "line": i,
        "assetType": {"type": "string", "enum": ASSET_TYPES}, "name": s, "evidence": s,
        "primitive": {"type": "string", "enum": PRIMITIVES}, "parameterSetIdentifier": s, "mode": s, "padding": s,
        "curve": s, "cryptoFunctions": {"type": "array", "items": {"type": "string", "enum": FUNCTIONS}},
        "oid": s, "classicalSecurityLevel": i, "nistQuantumSecurityLevel": i,
        "materialType": {"type": "string", "enum": MATERIAL_TYPES}, "size": i, "algorithm": s,
        "subjectName": s, "issuerName": s, "notValidBefore": s, "notValidAfter": s, "signatureAlgorithm": s,
        "subjectPublicKeyAlgorithm": s, "certificateFormat": s,
        "protocolType": {"type": "string", "enum": PROTOCOL_TYPES}, "version": s,
        "cipherSuites": {"type": "array", "items": s}, "purl": s,
    }
    item = {"type": "object", "properties": props, "required": ["file", "line", "assetType", "name"],
            "additionalProperties": False}
    return {"type": "object", "properties": {"findings": {"type": "array", "items": item}}, "required": ["findings"],
            "additionalProperties": False}


# --------------------------------------------------------------------------- #
# answers -> findings
# --------------------------------------------------------------------------- #

def parse_findings(content: str) -> list:
    text = (content or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", text)
    doc = json.loads(text)
    items = doc.get("findings") if isinstance(doc, dict) else doc
    if not isinstance(items, list):
        raise ValueError("no findings array in the answer")
    return [x for x in items if isinstance(x, dict)]


def _squash(s: Any) -> str:
    return re.sub(r"\s+", " ", str(s or "")).strip()


def snap_line(evidence: Any, f: SourceFile, line: int, start: int, end: int) -> Optional[int]:
    """The cited line if it shows the evidence, else the nearest line within SNAP_LINES that does; a line
    outside ``start..end`` is kept only when the evidence moves it inside."""
    ev = _squash(evidence)
    if ev.endswith("..."):
        ev = ev[:-3].rstrip()

    def shows(n: int) -> bool:
        return bool(ev) and start <= n <= end and (ev in _squash(f.lines[n - 1]) or ev in _squash(f.shown[n - 1]))

    if start <= line <= end and (not ev or shows(line)):
        return line
    if ev:
        for d in range(1, SNAP_LINES + 1):
            for n in (line - d, line + d):
                if shows(n):
                    return n
    return line if start <= line <= end else None


def clean_finding(raw: dict, chunk: tuple, files: dict) -> tuple:
    """``(finding, None)`` or ``(None, reason it was dropped)``."""
    ranges = {s.file: (s.start, s.end) for s in chunk}
    path = raw.get("file")
    if path not in ranges:
        if len(ranges) != 1:
            return None, "file not in the listing"
        path = next(iter(ranges))
    kind = raw.get("assetType")
    name = _squash(raw.get("name"))
    if kind not in ASSET_TYPES or not name or name.lower() in _EMPTY:
        return None, "no asset type or name"
    try:
        cited = int(raw.get("line"))
    except (TypeError, ValueError):
        return None, "no line"
    line = snap_line(raw.get("evidence"), files[path], cited, *ranges[path])
    if line is None:
        return None, "line outside the listing"
    out: dict = {"file": path, "line": line, "assetType": kind, "name": name}
    ev = _squash(raw.get("evidence"))[:120]
    if ev:
        out["evidence"] = ev
    for k in STRING_FIELDS:
        v = _squash(raw.get(k))
        if v and v.lower() not in _EMPTY:
            out[k] = v
    for k in INT_FIELDS:
        v = raw.get(k)
        if isinstance(v, bool) or v is None:
            continue
        try:
            n = int(v)
        except (TypeError, ValueError):
            continue
        if k == "nistQuantumSecurityLevel" and not 0 <= n <= 6:
            continue
        if n >= 0:
            out[k] = n
    for k, allowed in ENUM_FIELDS.items():
        v = str(raw.get(k) or "").strip().lower()
        if v in allowed:
            out[k] = v
    funcs = [str(x).lower() for x in raw.get("cryptoFunctions") or [] if str(x).lower() in FUNCTIONS]
    if funcs:
        out["cryptoFunctions"] = sorted(set(funcs))
    suites = [_squash(x) for x in raw.get("cipherSuites") or [] if _squash(x)]
    if suites:
        out["cipherSuites"] = list(dict.fromkeys(suites))
    if "oid" in out and not _OID.match(out["oid"]):
        del out["oid"]
    return out, None


# --------------------------------------------------------------------------- #
# findings -> CBOM
# --------------------------------------------------------------------------- #

def _norm(s: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(s or "").lower())


def _purl_base(purl: Optional[str]) -> Optional[str]:
    if not purl:
        return None
    base = purl.split("?", 1)[0].split("#", 1)[0]
    head, _, tail = base.rpartition("/")
    return (head + "/" + tail.split("@", 1)[0]).lower() if head else base.split("@", 1)[0].lower()


def _majority(values: list) -> Any:
    vals = [v for v in values if v not in (None, "", [])]
    if not vals:
        return None
    counts = Counter(json.dumps(v, sort_keys=True) for v in vals)
    best = max(counts.values())
    return next(v for v in vals if counts[json.dumps(v, sort_keys=True)] == best)


@dataclass
class _Group:
    kind: str
    findings: list = field(default_factory=list)
    places: dict = field(default_factory=dict)        # (file, line) -> evidence
    implied: bool = False
    ref: str = ""

    def add(self, f: dict) -> None:
        self.findings.append(f)
        self.places.setdefault((f["file"], f["line"]), f.get("evidence"))

    def value(self, key: str) -> Any:
        return _majority([f.get(key) for f in self.findings])

    @property
    def name(self) -> str:
        return self.value("name") or ""

    @property
    def first(self) -> tuple:
        return min(self.places) if self.places else ("", 0)


def _key(f: dict) -> tuple:
    kind = f["assetType"]
    if kind == "algorithm":
        return kind, _norm(f["name"])
    if kind == "related-crypto-material":
        return kind, _norm(f["name"]), f.get("materialType"), _norm(f.get("algorithm"))
    if kind == "certificate":
        return kind, _norm(f.get("subjectName") or f["name"])
    if kind == "protocol":
        return kind, f.get("protocolType") or _norm(f["name"]), f.get("version")
    return kind, _purl_base(f.get("purl")) or _norm(f["name"])


def build_cbom(findings: list, tool: dict, properties: list) -> dict:
    """A CycloneDX 1.6 CBOM: one component per asset, an occurrence per (file, line) it was reported on."""
    groups: dict = {}
    for f in findings:
        groups.setdefault(_key(f), _Group(f["assetType"])).add(f)

    def algorithm_group(name: str, places: dict) -> _Group:
        key = ("algorithm", _norm(name))
        if key not in groups:      # referenced but not reported on its own: implied where it was referenced
            g = _Group("algorithm", implied=True)
            g.findings.append({"name": name})
            g.places.update(places)
            groups[key] = g
        return groups[key]

    links: dict = {}                                 # id(group) -> {field: group}
    for g in list(groups.values()):
        if g.kind == "related-crypto-material" and g.value("algorithm"):
            links[id(g)] = {"algorithmRef": algorithm_group(g.value("algorithm"), g.places)}
        elif g.kind == "certificate":
            ln: dict = {}
            if g.value("signatureAlgorithm"):
                ln["signatureAlgorithmRef"] = algorithm_group(g.value("signatureAlgorithm"), g.places)
            if g.value("subjectPublicKeyAlgorithm"):
                alg = g.value("subjectPublicKeyAlgorithm")
                key = ("related-crypto-material", _norm(f"{alg} public key"), "public-key", _norm(alg))
                if key not in groups:
                    pk = _Group("related-crypto-material", implied=True)
                    pk.findings.append({"name": f"{alg} public key", "materialType": "public-key", "algorithm": alg})
                    pk.places.update(g.places)
                    groups[key] = pk
                    links[id(pk)] = {"algorithmRef": algorithm_group(alg, g.places)}
                ln["subjectPublicKeyRef"] = groups[key]
            links[id(g)] = ln
    order = {k: i for i, k in enumerate(ASSET_TYPES)}
    ordered = sorted(groups.values(), key=lambda g: (order[g.kind], _norm(g.name), g.first))
    prefix = {"algorithm": "algorithm", "related-crypto-material": "material", "certificate": "certificate",
              "protocol": "protocol", "library": "library"}
    for i, g in enumerate(ordered, 1):
        g.ref = f"{prefix[g.kind]}-{i}-{_norm(g.name)[:40] or 'unnamed'}"

    components = []
    for g in ordered:
        occ = [{"location": path, "line": line, **({"additionalContext": ev} if ev else {})}
               for (path, line), ev in sorted(g.places.items())]
        comp: dict = {"type": "library" if g.kind == "library" else "cryptographic-asset", "bom-ref": g.ref,
                      "name": g.name}
        ln = {k: v.ref for k, v in links.get(id(g), {}).items()}
        if g.kind == "algorithm":
            props = {k: g.value(k) for k in ("primitive", "parameterSetIdentifier", "mode", "padding", "curve",
                                            "classicalSecurityLevel", "nistQuantumSecurityLevel")}
            funcs = sorted({x for f in g.findings for x in f.get("cryptoFunctions") or []})
            if funcs:
                props["cryptoFunctions"] = funcs
            cp: dict = {"assetType": "algorithm", "algorithmProperties": {k: v for k, v in props.items() if v is not None}}
            if g.value("oid"):
                cp["oid"] = g.value("oid")
            comp["cryptoProperties"] = cp
        elif g.kind == "related-crypto-material":
            props = {"type": g.value("materialType"), "size": g.value("size"), **ln}
            comp["cryptoProperties"] = {"assetType": "related-crypto-material",
                                        "relatedCryptoMaterialProperties": {k: v for k, v in props.items() if v is not None}}
        elif g.kind == "certificate":
            props = {k: g.value(k) for k in ("subjectName", "issuerName", "notValidBefore", "notValidAfter",
                                            "certificateFormat")}
            props.update(ln)
            comp["cryptoProperties"] = {"assetType": "certificate",
                                        "certificateProperties": {k: v for k, v in props.items() if v is not None}}
        elif g.kind == "protocol":
            suites = list(dict.fromkeys(s for f in g.findings for s in f.get("cipherSuites") or []))
            props = {"type": g.value("protocolType") or "other", "version": g.value("version"),
                     "cipherSuites": [{"name": s} for s in suites] or None}
            comp["cryptoProperties"] = {"assetType": "protocol",
                                        "protocolProperties": {k: v for k, v in props.items() if v is not None}}
        else:
            for k in ("version", "purl"):
                if g.value(k):
                    comp[k] = g.value(k)
        if occ:
            comp["evidence"] = {"occurrences": occ}
        if g.implied:
            comp["properties"] = [{"name": "cbom-orchestrator:ollama:implied",
                                   "value": "referenced by another finding, not reported on its own"}]
        components.append(comp)
    digest = hashlib.sha256(json.dumps(components, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'cbom-orchestrator:ollama:' + digest)}",
        "version": 1,
        "metadata": {"timestamp": now_iso(), "tools": {"components": [tool]}, "properties": properties},
        "components": components,
    }


# --------------------------------------------------------------------------- #
# adapter
# --------------------------------------------------------------------------- #

@dataclass
class _Scan:
    """State of one case's scan, shared by the request threads."""
    deadline: float
    lock: threading.Lock = field(default_factory=threading.Lock)
    transcript: list = field(default_factory=list)
    failures: list = field(default_factory=list)
    dropped: Counter = field(default_factory=Counter)
    requests: int = 0
    cached: int = 0
    answered: int = 0
    prompt_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0
    timed_out: bool = False

    def record(self, entry: dict) -> None:
        with self.lock:
            self.transcript.append(entry)


def _describe(chunk: tuple) -> str:
    return ", ".join(f"{s.file}:{s.start}-{s.end}" for s in chunk)


class OllamaAdapter(ToolAdapter):
    def __init__(self, spec, config, docker=None):
        super().__init__(spec, config, docker)
        self.launcher = "local"
        self.opts: dict = {**DEFAULT_OPTIONS, **{k: v for k, v in (spec.options or {}).items() if v is not None}}
        self._placement: Optional[dict] = None       # where the model ran, checked after the first fresh answer
        self._placement_lock = threading.Lock()

    # ------------------------------------------------------------------ helpers
    def client(self) -> OllamaClient:
        return OllamaClient(normalize_host(self.opts.get("host")))

    def system_prompt(self) -> str:
        custom = self.opts.get("prompt_file")
        if custom:
            p = Path(os.path.expanduser(str(custom)))
            return (p if p.is_absolute() else self.config.root / p).read_text(encoding="utf-8")
        return resources.files("orchestrator").joinpath("data", "ollama", "system-prompt.md").read_text(encoding="utf-8")

    def prompt_digest(self) -> str:
        material = {"prompt": PROMPT_VERSION, "system": self.system_prompt(), "user": user_message((), {}),
                    "schema": finding_schema(["<file>"])}
        return hashlib.sha256(json.dumps(material, sort_keys=True).encode("utf-8")).hexdigest()

    def chunk_chars(self, system: Optional[str] = None) -> int:
        if self.opts.get("chunk_chars"):
            return int(self.opts["chunk_chars"])
        room = (int(self.opts["num_ctx"]) - int(self.opts["num_predict"])) * CHARS_PER_TOKEN
        return max(2000, room - len(system if system is not None else self.system_prompt()) - 200)

    def settings(self) -> dict:
        out = {k: self.opts[k] for k in ("think", "temperature", "seed", "num_ctx", "num_predict", "chunk_lines",
                                         "overlap_lines", "min_chunk_lines", "elide_base64", "exclude", "parallel")}
        out["chunk_chars"] = self.chunk_chars()
        return out

    def _model_info(self, client: OllamaClient, model: str, entry: Optional[dict] = None) -> dict:
        entry = entry or find_model(client.models(), model)
        if entry is None:
            return {"name": model, "pulled": False}
        show = client.show(model)
        details = show.get("details") or entry.get("details") or {}
        info = show.get("model_info") or {}
        arch = info.get("general.architecture")
        lic = str(show.get("license") or "").strip().splitlines()
        return {"name": model, "pulled": True, "digest": entry.get("digest"), "size": entry.get("size"),
                "modifiedAt": entry.get("modified_at"), "family": details.get("family"),
                "parameterSize": details.get("parameter_size"), "quantization": details.get("quantization_level"),
                "format": details.get("format"),
                "contextLength": info.get(f"{arch}.context_length") if arch else None,
                "capabilities": show.get("capabilities"), "thinking": show.get("thinking"),
                "license": lic[0][:120] if lic else None,
                "remote": entry.get("remote_host") or entry.get("remote_model") or None}

    # ------------------------------------------------------------------ version
    def resolve(self, pin: Optional[str] = None) -> ToolVersion:
        pin = pin or (self.config.get("tools", "pins", default={}) or {}).get(self.spec.id)
        model = str(pin or self.opts.get("model") or DEFAULT_MODEL).strip()
        client = self.client()
        server, note = ensure_server(client, str(self.opts.get("serve")), self.cache_dir)
        if version_tuple(server) != (0, 0, 0) and version_tuple(server) < MIN_SERVER:   # source builds say 0.0.0
            raise RuntimeError(f"Ollama {server} is too old: JSON-schema structured outputs need 0.5.0 or later")
        tv = ToolVersion.fixed(self.spec.id, self.spec.name, model, launcher="local", repo=self.spec.repo, tag=model,
                               source="ollama")
        cli = None
        exe = which("ollama")
        if exe:
            res = run_command([exe, "--version"], env={"OLLAMA_HOST": client.netloc}, timeout=60)
            found = re.findall(r"\d+\.\d+\.\d+[\w.+-]*", res.stdout + res.stderr)
            cli = found[0] if found else None
        tv.components["ollama"] = {"version": server, "host": client.host, "cli": cli}
        tv.components["model"] = self._model_info(client, model)
        tv.components["prompt"] = {"version": PROMPT_VERSION, "sha256": self.prompt_digest(),
                                   "file": str(self.opts.get("prompt_file") or "data/ollama/system-prompt.md")}
        tv.components["settings"] = self.settings()
        if note:
            tv.notes.append(note)
        return tv

    def install(self, version: ToolVersion, log_path: Optional[Path] = None) -> None:
        client = self.client()
        ensure_server(client, str(self.opts.get("serve")), self.cache_dir)
        model = version.version
        entry = find_model(client.models(), model)
        if entry is None:
            if not self.opts.get("pull"):
                raise RuntimeError(f"model {model} is not available and options.pull is off; run `ollama pull {model}`")
            exe = which("ollama")
            if exe and client.is_local:
                res = run_command([exe, "pull", model], env={"OLLAMA_HOST": client.netloc},
                                  timeout=float(self.opts["pull_timeout"]), log_path=log_path)
                if not res.ok:
                    why = "timed out" if res.timed_out else cli_error(res.stderr + "\n" + res.stdout)
                    raise RuntimeError(f"`ollama pull {model}` failed: {why}")
            else:
                client.pull(model, timeout=float(self.opts["pull_timeout"]))
            entry = find_model(client.models(), model)
            if entry is None:
                raise RuntimeError(f"model {model} is still missing after the pull")
        info = self._model_info(client, model, entry)
        version.components["model"] = info
        if info.get("remote") and not self.opts.get("allow_remote"):
            raise RuntimeError(f"{model} runs on {info['remote']}, not on this machine; pick a local model or set "
                               "options.allow_remote")
        expected = str(self.opts.get("model_digest") or "").removeprefix("sha256:")
        got = str(info.get("digest") or "").removeprefix("sha256:")
        if expected and not got.startswith(expected):
            raise RuntimeError(f"{model} has digest {got[:12]}, not the expected {expected[:12]}")

    # ------------------------------------------------------------------ scanning
    def _chat(self, client: OllamaClient, scan: _Scan, body: dict, digest: str) -> tuple:
        """``(answer, from cache)``."""
        key_doc = {k: v for k, v in body.items() if k != "keep_alive"}
        key = hashlib.sha256(json.dumps({"digest": digest, "request": key_doc}, sort_keys=True).encode("utf-8")).hexdigest()
        path = self.cache_dir / "responses" / key[:2] / f"{key}.json"
        if self.opts.get("cache") and digest and path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))["response"], True
            except (OSError, ValueError, KeyError):
                pass
        remaining = scan.deadline - time.monotonic()
        if remaining <= 5:
            raise TimeoutError("case timeout reached")
        answer = client.chat(body, timeout=min(float(self.opts["request_timeout"]), remaining))
        if self._placement is None:
            self._check_placement(client, str(body.get("model")))
        if self.opts.get("cache") and digest and answer.get("done"):
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps({"savedAt": now_iso(), "response": answer}), encoding="utf-8")
            os.replace(tmp, path)
        return answer, False

    def _check_placement(self, client: OllamaClient, model: str) -> None:
        """Once per run: say so when the model is not (wholly) in GPU memory, because that is why it is slow."""
        with self._placement_lock:
            if self._placement is not None:
                return
            try:
                where = placement(find_model(client.running(), model))
            except OllamaError:
                where = None
            self._placement = where or {"where": "unknown"}
        note = placement_note(model, self._placement)
        if note:
            log.warning("%s; `orchestrator run --skip-tool %s` leaves the LLM out of a run", note, self.spec.id)

    def _scan(self, client: OllamaClient, scan: _Scan, files: dict, chunk: tuple, index: str, base: dict,
              digest: str) -> list:
        entry: dict = {"index": index, "segments": [dataclasses.asdict(s) for s in chunk]}
        if time.monotonic() >= scan.deadline:
            scan.timed_out = True
            entry["error"] = "skipped: case timeout reached"
            scan.record(entry)
            return []
        message = user_message(chunk, files)
        body = {**base, "messages": [base["messages"][0], {"role": "user", "content": message}],
                "format": finding_schema([s.file for s in chunk])}
        entry["prompt"] = message
        try:
            answer, cached = self._chat(client, scan, body, digest)
        except TimeoutError:
            scan.timed_out = True
            entry["error"] = "skipped: case timeout reached"
            scan.record(entry)
            return []
        except OllamaError as exc:
            entry["error"] = str(exc)
            scan.record(entry)
            with scan.lock:
                scan.requests += 1
            if smaller_chunk_may_help(exc):
                halves = split_chunk(chunk, int(self.opts["min_chunk_lines"]))
                if halves and time.monotonic() < scan.deadline:
                    return (self._scan(client, scan, files, halves[0], index + ".1", base, digest)
                            + self._scan(client, scan, files, halves[1], index + ".2", base, digest))
            with scan.lock:
                scan.failures.append(f"{_describe(chunk)}: {exc}")
            return []
        msg = answer.get("message") or {}
        entry.update({"cached": cached, "doneReason": answer.get("done_reason"), "answer": msg.get("content"),
                      "promptTokens": answer.get("prompt_eval_count"), "outputTokens": answer.get("eval_count"),
                      "seconds": round((answer.get("total_duration") or 0) / 1e9, 2)})
        if msg.get("thinking"):
            entry["thinking"] = msg["thinking"]
        with scan.lock:
            scan.requests += 1
            scan.cached += int(cached)
            if not cached:
                scan.prompt_tokens += int(answer.get("prompt_eval_count") or 0)
                scan.output_tokens += int(answer.get("eval_count") or 0)
                scan.seconds += (answer.get("total_duration") or 0) / 1e9
        try:
            if answer.get("done_reason") == "length":
                raise ValueError(f"the answer was cut off by num_predict ({self.opts['num_predict']} tokens) "
                                 "or the end of the context window")
            raw = parse_findings(msg.get("content") or "")
        except ValueError as exc:
            entry["error"] = f"unusable answer: {exc}"
            scan.record(entry)
            halves = split_chunk(chunk, int(self.opts["min_chunk_lines"]))
            if halves:
                return (self._scan(client, scan, files, halves[0], index + ".1", base, digest)
                        + self._scan(client, scan, files, halves[1], index + ".2", base, digest))
            with scan.lock:
                scan.failures.append(f"{_describe(chunk)}: unusable answer ({exc})")
            return []
        findings = []
        for r in raw:
            f, why = clean_finding(r, chunk, files)
            if f is None:
                with scan.lock:
                    scan.dropped[why] += 1
            else:
                findings.append(f)
        entry["findings"] = len(findings)
        entry["dropped"] = len(raw) - len(findings)
        with scan.lock:
            scan.answered += 1
        scan.record(entry)
        return findings

    def run(self, case: Case, workdir: Path, version: ToolVersion, out_dir: Path, log_path: Path) -> ToolRunResult:
        if not self.supports(case):
            return ToolRunResult("unsupported", notes=[f"no language entry for {case.language}"])
        started = time.monotonic()
        model = version.version
        client = self.client()
        try:
            ensure_server(client, str(self.opts.get("serve")), self.cache_dir)
            info = version.components.get("model") or {}
            if not info.get("pulled"):
                info = self._model_info(client, model)
            if not info.get("pulled"):
                return ToolRunResult("failed", log_path=log_path, notes=[
                    f"model {model} is not available; run `orchestrator tools install {self.spec.id}` "
                    f"or `ollama pull {model}`"])
        except OllamaError as exc:
            return ToolRunResult("failed", log_path=log_path, notes=[str(exc)])
        think, think_note = think_setting(self.opts.get("think"), info)
        files_list, skipped = collect_files(workdir, list(self.opts.get("exclude") or []),
                                            int(self.opts["max_file_bytes"]), bool(self.opts["elide_base64"]),
                                            int(self.opts["max_line_chars"]))
        files = {f.path: f for f in files_list}
        system = self.system_prompt()
        chunks = make_chunks(files_list, int(self.opts["chunk_lines"]), int(self.opts["overlap_lines"]),
                             self.chunk_chars(system))
        # truncate/shift off: an over-long prompt is refused (and its chunk split) instead of losing its start,
        # instructions included, and a full context ends the answer instead of discarding half the prompt
        base: dict = {"model": model, "messages": [{"role": "system", "content": system}], "stream": False,
                      "keep_alive": self.opts.get("keep_alive"), "truncate": False, "shift": False,
                      "options": {"temperature": self.opts["temperature"], "seed": self.opts["seed"],
                                  "num_ctx": int(self.opts["num_ctx"]), "num_predict": int(self.opts["num_predict"])}}
        if think is not None:
            base["think"] = think
        scan = _Scan(deadline=started + self.timeout())
        digest = str(info.get("digest") or "")
        workers = max(1, int(self.opts.get("parallel") or 1))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda ic: self._scan(client, scan, files, ic[1], str(ic[0]), base, digest),
                                    enumerate(chunks, 1)))
        findings = [f for part in results for f in part]

        out_dir.mkdir(parents=True, exist_ok=True)
        settings = {**self.settings(), "think": think}
        tool = {"type": "application", "name": self.spec.id, "version": model,
                "description": f"{self.spec.name}: {model} prompted by cbom-orchestrator"}
        properties = [{"name": f"cbom-orchestrator:ollama:{k}", "value": str(v)} for k, v in (
            ("model", model), ("digest", digest or "unknown"),
            ("ollamaVersion", (version.components.get("ollama") or {}).get("version") or "unknown"),
            ("promptVersion", PROMPT_VERSION), ("promptSha256", self.prompt_digest()),
            ("settings", json.dumps(settings, sort_keys=True)))]
        cbom = build_cbom(findings, tool, properties)
        dest = out_dir / "cbom.json"
        dest.write_text(json.dumps(cbom, indent=1) + "\n", encoding="utf-8")
        order = lambda e: [int(x) for x in str(e.get("index", "0")).split(".")]  # noqa: E731
        with open(out_dir / "llm-transcript.jsonl", "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"model": model, "digest": digest, "settings": settings, "system": system,
                                 "skipped": [{"file": p, "reason": r} for p, r in skipped]}) + "\n")
            for e in sorted(scan.transcript, key=order):
                fh.write(json.dumps(e) + "\n")

        took = time.monotonic() - started
        short = digest.removeprefix("sha256:")[:12]        # the ID `ollama list` shows
        summary = (f"{model} ({short or 'digest unknown'}): {len(files)} file(s) in {len(chunks)} chunk(s), "
                   f"{scan.requests} request(s), {scan.cached} from the cache, {scan.prompt_tokens} prompt + "
                   f"{scan.output_tokens} output tokens, {took:.0f}s; {len(findings)} finding(s) -> "
                   f"{len(cbom['components'])} component(s)")
        notes = [summary]
        if think_note:
            notes.append(think_note)
        where = self._placement or {}
        if placement_note(model, where):
            notes.append(placement_note(model, where))
        if skipped:
            notes.append("not shown to the model: " + ", ".join(f"{p} ({r})" for p, r in skipped))
        if scan.dropped:
            notes.append("findings dropped: " + ", ".join(f"{n} {why}" for why, n in sorted(scan.dropped.items())))
        notes += [f"failed: {x}" for x in scan.failures[:5]]
        if len(scan.failures) > 5:
            notes.append(f"... and {len(scan.failures) - 5} more failed request(s); see llm-transcript.jsonl")
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(notes) + "\n")
        if scan.timed_out:
            status = "timeout"
            notes.append(f"case timeout ({self.timeout()}s) reached; the CBOM holds what was scanned until then")
        elif chunks and not scan.answered:
            status = "failed"
        else:
            status = "ok" if cbom["components"] else "empty"
        return ToolRunResult(status, dest, 0 if status in ("ok", "empty") else None, took, log_path,
                             ["ollama", "chat", model, f"{len(chunks)} chunks"], notes,
                             {"transcript": str(out_dir / "llm-transcript.jsonl"), "requests": scan.requests,
                              "cachedRequests": scan.cached, "promptTokens": scan.prompt_tokens,
                              "outputTokens": scan.output_tokens, "think": think,
                              "placement": where.get("where")})
