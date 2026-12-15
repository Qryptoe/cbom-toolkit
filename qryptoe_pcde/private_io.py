"""Exclusive owner-only named output for the trusted local PCDE CLI.

POSIX mode is restricted at creation, never widened after opening.
This is not protection against untrusted parent directories or Windows ACLs.
"""
import os


def open_private_output(path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    try:
        return os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise

# Private staging and bounded serialization for the trusted local CLI.
# os.link publishes without overwriting; supported qualification target Linux.
import json
import tempfile
from pathlib import Path
from contextlib import contextmanager
from qryptoe_cbom import input as json_input


class OutputLimitError(ValueError):
    pass


def write_bounded_json(stream, value, max_bytes, *, pretty=True):
    """Write exact UTF-8 bytes, counting escaped bytes and the final newline."""
    json_input.check_structure(value)
    encoder = json.JSONEncoder(ensure_ascii=True, sort_keys=pretty,
                               allow_nan=False, indent=2 if pretty else None,
                               separators=None if pretty else (",", ":"))
    written = 0
    for chunk in encoder.iterencode(value):
        raw = chunk.encode("utf-8")
        if written + len(raw) + (1 if pretty else 0) > max_bytes:
            raise OutputLimitError("Serialized JSON exceeds byte limit")
        stream.write(raw)
        written += len(raw)
    if pretty:
        if written + 1 > max_bytes:
            raise OutputLimitError("Serialized JSON exceeds byte limit")
        stream.write(b"\n")
        written += 1
    return written


@contextmanager
def stage_json(path, value):
    """Validate and stage one file without creating the requested final name."""
    path = Path(path)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent,
                                         prefix=".pcde-stage-", delete=False) as stream:
            temp = Path(stream.name)
            write_bounded_json(stream, value, json_input.MAX_BYTES)
            stream.flush()
            os.fsync(stream.fileno())
        # Reparse the staged bytes with the actual downstream reader; catches
        # duplicate JSON keys from non-string keys and other encoding issues.
        json_input.read_document(temp)
        yield temp
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def write_private_json(path, value):
    """Publish a complete, reader-compatible file without replacing a target."""
    with stage_json(path, value) as staged:
        os.link(staged, path)


def write_private_json_pair(first_path, first, second_path, second):
    """Stage both before publication; rollback on ordinary second-link failure.

    This is not an atomic multi-file transaction. A process crash between links
    may expose one complete file; consumers must still require the bound pair.
    Trusted exclusive parent directories are mandatory.
    """
    with stage_json(first_path, first) as a, stage_json(second_path, second) as b:
        os.link(a, first_path)
        try:
            os.link(b, second_path)
        except OSError:
            Path(first_path).unlink()
            raise
