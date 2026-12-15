"""Trusted local cache for all discovery routes. No authenticated cache claims."""
import hashlib
import json
import sys
import unicodedata
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from . import engine, detectors, structured, dependencies, configuration
from .cache import _load_cache, _save_cache
from qryptoe_cbom import input as cbom_input

FORMAT = "qryptoe-pcde-shared-cache/0.1"
MAX_BATCH_BYTES = 8 * 1024 * 1024
MAX_BATCH_FILES = 64
PARALLEL_MIN_FILES = 32

def digest(value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()

def fingerprint():
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    from . import shared, cache, private_io
    sources = [detectors, structured, dependencies, configuration, engine, shared, cache, private_io, cbom_input]
    return digest([sys.version, unicodedata.unidata_version, cryptography.__version__,
                   backend.openssl_version_text(), sys.platform,
                   hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   *[hashlib.sha256(Path(m.__file__).read_bytes()).hexdigest() for m in sources]])

def valid(entry, content_hash, rel, targets):
    if not isinstance(entry, dict) or entry.get("sha256") != content_hash:
        return False
    payload = entry.get("payload")
    if not isinstance(payload, dict) or set(payload) != {"records", "gaps"}:
        return False
    records, gaps = payload["records"], payload["gaps"]
    if not isinstance(records, dict) or not isinstance(gaps, dict):
        return False
    if set(records) != set(targets) or set(gaps) != set(targets):
        return False
    count = 0
    for channel in targets:
        rows, reasons = records[channel], gaps[channel]
        if not isinstance(rows, list) or not isinstance(reasons, list):
            return False
        count += len(rows) + len(reasons)
        if count > engine.MAX_FINDINGS:
            return False
        for row in rows:
            if not isinstance(row, dict) or row.get("path") != rel or not isinstance(row.get("detector"), str):
                return False
            if channel == "token":
                if row.get("label") not in detectors.GROUPS.get(row["detector"], ()) or row.get("status") != "source_reference_not_verified":
                    return False
                if any(type(row.get(k)) is not int or row[k] < 1 for k in ("line","column")):
                    return False
            elif channel == "public_object":
                if row.get("asset_type") not in ("certificate","public_key") or row.get("status") != "parsed_public_object_not_operationally_verified":
                    return False
            elif channel == "configuration":
                if row.get("detector") not in ("nginx_tls_config","openssh_server_config") or row.get("status") != "configuration_declaration_not_effective_verified" or row.get("operational_use") != "not_verified":
                    return False
            elif row.get("detector") not in ("python_crypto_manifest","npm_crypto_manifest") or row.get("status") not in ("declared_name_not_resolved","lock_record_not_installed_verified"):
                return False
        if not all(isinstance(reason,str) for reason in reasons):
            return False
    try:
        return entry.get("payload_sha256") == digest(payload)
    except (ValueError, TypeError, RecursionError):
        return False

class CacheSession:
    def __init__(self, root, path):
        original = Path(root)
        if original.is_symlink():
            raise ValueError("Scan root must not be symlink")
        self.root = original.resolve(strict=True)
        candidate = Path(path)
        if candidate.is_symlink():
            raise ValueError("Cache must not be symlink")
        self.path = candidate.resolve()
        if self.path == self.root or self.root in self.path.parents or not self.path.parent.is_dir():
            raise ValueError("Use private cache outside scan root")
        self.fingerprint = fingerprint()
        self.previous, self.load_status = _load_cache(self.path, self.fingerprint, self.root, FORMAT)
        self.entries = {}
        self.hits = self.misses = self.read_failures = self.parallel_batches = self.serial_batches = 0
        self.pool_started = False

    def evaluate(self, paths, workers, parse, routes):
        pending = []
        pending_bytes = 0
        pool = None
        total = 0
        def flush():
            nonlocal pool, pending_bytes
            if not pending:
                return
            tasks = [(rel, raw, size) for rel, raw, size, _ in pending]
            if workers > 1 and len(tasks) >= PARALLEL_MIN_FILES:
                if pool is None:
                    pool = ProcessPoolExecutor(max_workers=workers)
                    self.pool_started = True
                results = pool.map(parse, tasks, chunksize=4)
                self.parallel_batches += 1
            else:
                results = map(parse, tasks)
                self.serial_batches += 1
            for (rel, _, _, content_hash), result in zip(pending, results, strict=True):
                _, records, gaps, _ = result
                payload = {"records": records, "gaps": gaps}
                self.entries[rel] = {"sha256": content_hash, "payload": payload,
                                     "payload_sha256": digest(payload)}
                yield result
            pending.clear()
            pending_bytes = 0
        try:
            for path, rel in paths:
                targets = routes(rel)
                raw, reason, size = engine.read_bytes(path)
                total += size
                if total > engine.MAX_TOTAL_BYTES:
                    raise ValueError("Actual bytes exceed unified corpus limit")
                if reason:
                    self.read_failures += 1
                    yield rel, {k:[] for k in targets}, {k:[reason] for k in targets}, size
                    continue
                h = hashlib.sha256(raw).hexdigest()
                entry = self.previous.get(rel)
                if valid(entry,h,rel,targets):
                    self.hits += 1
                    self.entries[rel] = entry
                    yield rel, entry["payload"]["records"], entry["payload"]["gaps"], size
                else:
                    self.misses += 1
                    if pending and (len(pending) >= MAX_BATCH_FILES or pending_bytes + size > MAX_BATCH_BYTES):
                        yield from flush()
                    pending.append((rel,raw,size,h))
                    pending_bytes += size
            yield from flush()
        finally:
            if pool is not None:
                pool.shutdown(wait=True,cancel_futures=True)

    def finish(self):
        saved = _save_cache(self.path, {"format":FORMAT,"root":str(self.root),
                                        "rule_fingerprint":self.fingerprint,"entries":self.entries})
        return {"load_status":self.load_status,"save_status":saved,"hits":self.hits,
                "misses":self.misses,"read_failures":self.read_failures,
                "removed_entries":len(set(self.previous)-set(self.entries)),
                "parallel_batches":self.parallel_batches,"serial_batches":self.serial_batches,
                "pool_started":self.pool_started,"rule_fingerprint":self.fingerprint}
