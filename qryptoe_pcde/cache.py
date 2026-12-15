"""Trusted local, content-verified incremental scan; cache is not authenticated."""
import hashlib
import json
import os
import stat
import sys
import tempfile
import unicodedata
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from . import detectors
from .private_io import write_bounded_json, OutputLimitError
from qryptoe_cbom import input as json_input
from .engine import inventory, read_text, MAX_TOTAL_BYTES, MAX_FINDINGS, MAX_FILES

CACHE_FORMAT = "qryptoe-pcde-cache/0.1"
MAX_CACHE_BYTES = 16 * 1024 * 1024
PARALLEL_MIN_FILES = 32
MAX_BATCH_BYTES = 8 * 1024 * 1024

def rule_fingerprint():
    h = hashlib.sha256()
    h.update(Path(detectors.__file__).read_bytes())
    from . import engine
    h.update(Path(engine.__file__).read_bytes())
    h.update(Path(__file__).read_bytes())
    from . import private_io
    h.update(Path(private_io.__file__).read_bytes())
    h.update(Path(json_input.__file__).read_bytes())
    h.update(sys.version.encode("utf-8"))
    h.update(unicodedata.unidata_version.encode("ascii"))
    return h.hexdigest()

def _valid_entry(entry, digest):
    if not isinstance(entry, dict) or entry.get("sha256") != digest:
        return False
    rows = entry.get("rows")
    if not isinstance(rows, list) or len(rows) > MAX_FINDINGS:
        return False
    seen = set()
    for row in rows:
        if not isinstance(row, list) or len(row) != 4:
            return False
        line, col, group, label = row
        if (type(line) is not int or type(col) is not int or line < 1 or col < 1
                or not isinstance(group, str) or not isinstance(label, str)
                or label not in detectors.GROUPS.get(group, ())):
            return False
        key = tuple(row)
        if key in seen:
            return False
        seen.add(key)
    return True

def _load_cache(path, fingerprint, root, cache_format=CACHE_FORMAT):
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return {}, "unusable"
            raw = stream.read(MAX_CACHE_BYTES + 1)
        if len(raw) > MAX_CACHE_BYTES:
            return {}, "oversize"
        doc = json.loads(raw, object_pairs_hook=json_input.unique_object,
                         parse_constant=json_input.reject_constant, parse_float=json_input.finite_float)
        json_input.check_structure(doc)
    except FileNotFoundError:
        return {}, "new"
    except (OSError, ValueError, RecursionError):
        return {}, "unusable"
    if not isinstance(doc, dict) or doc.get("format") != cache_format:
        return {}, "unusable"
    if doc.get("rule_fingerprint") != fingerprint or doc.get("root") != str(root):
        return {}, "invalidated"
    entries = doc.get("entries")
    if not isinstance(entries, dict) or len(entries) > MAX_FILES:
        return {}, "unusable"
    return entries, "loaded"

def _save_cache(path, data):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, prefix=".pcde-", delete=False) as stream:
            tmp = Path(stream.name)
            try:
                write_bounded_json(stream, data, MAX_CACHE_BYTES, pretty=False)
            except (ValueError, TypeError, RecursionError):
                return "not_saved_size_limit"
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        return "saved"
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)

def scan_incremental(root, cache_path, workers=1):
    if type(workers) is not int or not 1 <= workers <= 8:
        raise ValueError("Workers must be an integer from 1 to 8")
    original_root = Path(root)
    if original_root.is_symlink():
        raise ValueError("Scan root must not be a symlink")
    root = original_root.resolve(strict=True)
    path = Path(cache_path)
    if path.is_symlink():
        raise ValueError("Cache must not be a symlink")
    path = path.resolve()
    if path == root or root in path.parents or not path.parent.is_dir():
        raise ValueError("Use an existing private cache directory outside scan root")
    fingerprint = rule_fingerprint()
    previous, cache_status = _load_cache(path, fingerprint, root)
    paths, skipped = inventory(root)
    observations, entries = [], {}
    hits = misses = read_attempts = bytes_read = 0
    pending = []
    pending_bytes = 0
    pool = None
    parallel_batches = serial_batches = 0

    def accept(rel, digest, rows):
        if len(observations) + len(rows) + len(skipped) > MAX_FINDINGS:
            raise ValueError("Observation limit exceeded")
        rows = [list(row) for row in rows]
        entries[rel] = {"sha256": digest, "rows": rows}
        observations.extend((rel, line, col, group, label) for line, col, group, label in rows)

    def flush():
        nonlocal pool, pending_bytes, parallel_batches, serial_batches
        if not pending:
            return
        if workers > 1 and len(pending) >= PARALLEL_MIN_FILES:
            if pool is None:
                pool = ProcessPoolExecutor(max_workers=workers)
            results = pool.map(detectors.detect, (content for _, _, content, _ in pending), chunksize=4)
            parallel_batches += 1
        else:
            results = map(detectors.detect, (content for _, _, content, _ in pending))
            serial_batches += 1
        for (rel, digest, _, _), rows in zip(pending, results, strict=True):
            accept(rel, digest, rows)
        pending.clear()
        pending_bytes = 0

    try:
        for file_path, rel in paths:
            raw, content, reason, count = read_text(file_path)
            read_attempts += 1
            bytes_read += count
            if bytes_read > MAX_TOTAL_BYTES:
                raise ValueError("Actual bytes exceed corpus limit")
            if reason:
                if len(skipped) + len(observations) >= MAX_FINDINGS:
                    raise ValueError("Report limit exceeded")
                skipped.append((rel, reason))
                continue
            digest = hashlib.sha256(raw).hexdigest()
            entry = previous.get(rel)
            if _valid_entry(entry, digest):
                hits += 1
                accept(rel, digest, entry["rows"])
            else:
                misses += 1
                # Use a bounded batch; large files may use serial fallback.
                if pending and (len(pending) >= 64 or pending_bytes + count > MAX_BATCH_BYTES):
                    flush()
                pending.append((rel, digest, content, count))
                pending_bytes += count
        flush()
    finally:
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
    removed = len(set(previous) - set(entries))
    saved = _save_cache(path, {"format": CACHE_FORMAT, "root": str(root),
                                "rule_fingerprint": fingerprint, "entries": entries})
    return {"format": "qryptoe-pcde-observations/0.1", "ruleset": detectors.RULESET_VERSION,
            "mode": "incremental" if workers == 1 else "adaptive", "detector_count": len(detectors.GROUPS),
            "eligible_files": len(paths), "scanned_files": hits + misses,
            "read_attempts": read_attempts, "bytes_read": bytes_read,
            "cache": {"load_status": cache_status, "save_status": saved, "hits": hits,
                      "misses": misses, "removed_entries": removed,
                      "detector_file_evaluations": misses,
                      "workers_requested": workers, "parallel_batches": parallel_batches,
                      "serial_batches": serial_batches, "pool_started": pool is not None,
                      "rule_fingerprint": fingerprint},
            "observations": [{"path": p, "line": l, "column": c, "detector": g,
                              "label": label, "status": "source_reference_not_verified"}
                             for p, l, c, g, label in sorted(observations)],
            "skipped": [{"path": p, "reason": why} for p, why in sorted(skipped)],
            "limitations": "Trusted local cache only; every eligible file is read and hashed. Exact token references are not confirmed usage."}
