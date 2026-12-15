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
