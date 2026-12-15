"""Conservative local CLI input limits; not a security sandbox."""
import json
import math
import os
import stat

MAX_BYTES = 16 * 1024 * 1024
MAX_DEPTH = 64
MAX_VALUES = 500000

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key] = value
    return result

def reject_constant(value):
    raise ValueError("Invalid JSON constant")

def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Nonfinite JSON number")
    return result

def read_document(path, max_bytes=MAX_BYTES):
    # Reject static non-regular files before open, then validate the descriptor.
    # POSIX flags guard final-component symlinks and FIFOs; ancestor races and
    # Windows reparse-point security are outside the trusted-local model.
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("Expected a regular non-symlink JSON file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected a regular JSON file")
        if info.st_size > max_bytes:
            raise ValueError("Input exceeds byte limit")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(max_bytes + 1)
    finally:
        if fd is not None:
            os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError("Input exceeds byte limit")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                     parse_constant=reject_constant, parse_float=finite_float)
    check_structure(doc)
    return doc


def check_structure(doc):
    """Apply the same depth and value limits to parsed input and generated JSON."""
    # Iterator stack is proportional to nesting depth, not container width.
    stack = [(iter((doc,)), 0)]
    count = 0
    while stack:
        items, depth = stack[-1]
        try:
            value = next(items)
        except StopIteration:
            stack.pop()
            continue
        count += 1
        if depth > MAX_DEPTH or count > MAX_VALUES:
            raise ValueError("Input exceeds structural limit")
        if isinstance(value, dict):
            stack.append((iter(value.values()), depth + 1))
        elif isinstance(value, (list, tuple)):
            stack.append((iter(value), depth + 1))
