"""Bounded local scanner prototype. Not hardened for adversarial filesystem changes."""
import os
import stat
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from .detectors import GROUPS, RULESET_VERSION, detect

MAX_FILES = 10000
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 100000
# Count all visited entries, even those excluded from scanner routes.
MAX_VISITED_ENTRIES = 20000
MAX_RELATIVE_PATH_BYTES = 1024
MAX_DIRECTORY_DEPTH = 64
EXTENSIONS = {".py", ".js", ".ts", ".java", ".go", ".c", ".h", ".cpp", ".cs",
              ".json", ".yaml", ".yml", ".toml", ".conf", ".txt"}
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", "vendor", "build", "dist"}

def inventory(root, extensions=EXTENSIONS, filenames=None, extra_filenames=()):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Expected a non-symlink local directory")
    paths, skipped = [], []
    total = visited = 0
    pending = [(root, 0)]
    # scandir streams entries; os.walk materializes entire directory listings.
    # This is still a trusted stable-tree walk, not descriptor-based confinement.
    while pending:
        current, depth = pending.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                visited += 1
                if visited > MAX_VISITED_ENTRIES:
                    raise ValueError("Visited entry limit exceeded")
                name = entry.name
                p = current / name
                rel = p.relative_to(root).as_posix()
                if len(os.fsencode(rel)) > MAX_RELATIVE_PATH_BYTES:
                    raise ValueError("Relative path byte limit exceeded")
                # Preserve prior directory-symlink exclusion semantics; this
                # metadata query does not enumerate or read the symlink target.
                if entry.is_dir():
                    if name.startswith(".") or name in SKIP_DIRS or entry.is_symlink():
                        skipped.append((rel, "directory_excluded"))
                    else:
                        if depth + 1 > MAX_DIRECTORY_DEPTH:
                            raise ValueError("Directory depth limit exceeded")
                        pending.append((p, depth + 1))
                    continue
                if name.startswith(".") or (extensions is not None and p.suffix.lower() not in extensions and name not in extra_filenames) or (filenames is not None and name not in filenames):
                    skipped.append((rel, "file_type_excluded"))
                    continue
                info = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode):
                    skipped.append((rel, "non_regular_or_symlink"))
                    continue
                if info.st_size > MAX_FILE_BYTES:
                    skipped.append((rel, "file_size_limit"))
                    continue
                total += info.st_size
                if len(paths) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                    raise ValueError("Inventory exceeds configured corpus limit")
                paths.append((str(p), rel))
    return sorted(paths), sorted(skipped)


def read_bytes(path):
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None, "non_regular_file", 0
            raw = stream.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            return None, "file_size_limit", len(raw)
    except OSError:
        return None, "read_error", 0
    return raw, None, len(raw)

def read_text(path):
    raw, reason, count = read_bytes(path)
    if reason:
        return None, None, reason, count
    try:
        return raw, raw.decode("utf-8"), None, count
    except UnicodeError:
        return None, None, "invalid_utf8", count

def _read_detect(task):
    path, rel, groups = task
    raw, text, reason, count = read_text(path)
    if reason:
        return rel, [], reason, count
    rows = detect(text, groups)
    if len(rows) > MAX_FINDINGS:
        raise ValueError("Per-file observation limit exceeded")
    return rel, rows, None, count

def scan(root, mode="serial", workers=2):
    """Compare detector-major repeated reads with scan-once serial and process shards."""
    if mode not in ("reference", "serial", "parallel"):
        raise ValueError("Unknown scan mode")
    if type(workers) is not int or not 1 <= workers <= 8:
        raise ValueError("Workers must be an integer from 1 to 8")
    root = Path(root)
    paths, excluded = inventory(root)
    findings, failures = set(), set(excluded)
    attempts = bytes_read = 0
    scanned = set()
    pass_bytes = 0
    def consume(results):
        nonlocal attempts, bytes_read, pass_bytes
        for rel, rows, reason, count in results:
            attempts += 1
            bytes_read += count
            pass_bytes += count
            if pass_bytes > MAX_TOTAL_BYTES:
                raise ValueError("Actual bytes exceed corpus limit")
            if reason:
                failures.add((rel, reason))
                if len(findings) + len(failures) > MAX_FINDINGS:
                    raise ValueError("Report limit exceeded")
                continue
            scanned.add(rel)
            findings.update((rel, line, col, group, label) for line, col, group, label in rows)
            if len(findings) + len(failures) > MAX_FINDINGS:
                raise ValueError("Report limit exceeded")
    if mode == "reference":
        for group in GROUPS:
            pass_bytes = 0
            consume(map(_read_detect, ((path, rel, (group,)) for path, rel in paths)))
    else:
        tasks = [(path, rel, tuple(GROUPS)) for path, rel in paths]
        if mode == "parallel":
            with ProcessPoolExecutor(max_workers=workers) as pool:
                # Bounded batches avoid submitting an entire corpus at once.
                for offset in range(0, len(tasks), workers * 8):
                    consume(pool.map(_read_detect, tasks[offset:offset + workers * 8]))
        else:
            consume(map(_read_detect, tasks))
    return {"format": "qryptoe-pcde-observations/0.1", "ruleset": RULESET_VERSION,
            "mode": mode, "detector_count": len(GROUPS),
            "eligible_files": len(paths), "scanned_files": len(scanned),
            "read_attempts": attempts, "bytes_read": bytes_read,
            "observations": [{"path": p, "line": l, "column": c, "detector": g,
                              "label": label, "status": "source_reference_not_verified"}
                             for p, l, c, g, label in sorted(findings)],
            "skipped": [{"path": p, "reason": why} for p, why in sorted(failures)],
            "limitations": "Exact token references only, not runtime use, key material discovery, complete inventory or CBOM."}
