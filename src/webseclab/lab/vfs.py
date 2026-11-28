"""An in-memory virtual filesystem with POSIX semantics (PLAN.md D13).

A dict tree: a folder is a dict, a file is bytes. Paths are resolved component by component, the
way a kernel does it: `.` stays, `..` goes to the parent (the parent of `/` is `/`), and a step
through a missing or non-folder entry fails. A NUL ends the path, as it does in C APIs: that is the
mechanism of the textbook `%00` truncation, modelled here because Python's own `open` refuses NUL.

Nothing here touches the real filesystem. No symlinks, no drive letters, no case folding.
"""

from __future__ import annotations

import posixpath
from collections.abc import Mapping

Tree = dict[str, "Tree | bytes"]


class VfsNotFoundError(LookupError):
    """No file at that path (missing, or a folder)."""


class VirtualFileSystem:
    def __init__(self, files: Mapping[str, bytes]) -> None:
        self._root: Tree = {}
        for path, data in files.items():
            self._add(path, data)

    def _add(self, path: str, data: bytes) -> None:
        if not posixpath.isabs(path) or posixpath.normpath(path) != path or path == "/":
            raise ValueError(f"seed paths are absolute and normalized: {path!r}")
        *folders, name = path[1:].split("/")
        node = self._root
        for folder in folders:
            child = node.setdefault(folder, {})
            if not isinstance(child, dict):
                raise ValueError(f"{path!r} goes through a file")
            node = child
        if name in node:
            raise ValueError(f"{path!r} is defined twice")
        node[name] = data

    def resolve(self, path: str) -> str:
        """The canonical absolute path of the file that `path` names."""
        return self._walk(path)[0]

    def read(self, path: str) -> bytes:
        return self._walk(path)[1]

    def _walk(self, path: str) -> tuple[str, bytes]:
        path = path.split("\x00", 1)[0]
        if not posixpath.isabs(path):
            raise VfsNotFoundError(path)
        names: list[str] = []
        folders: list[Tree] = [self._root]
        node: Tree | bytes = self._root
        for part in path.split("/"):
            if not isinstance(node, dict):
                raise VfsNotFoundError(path)  # something follows a file
            if part in ("", "."):
                continue
            if part == "..":
                if names:
                    names.pop()
                    folders.pop()
                node = folders[-1]
                continue
            child = node.get(part)
            if child is None:
                raise VfsNotFoundError(path)
            node = child
            names.append(part)
            folders.append(child if isinstance(child, dict) else {})
        if isinstance(node, dict):
            raise VfsNotFoundError(path)
        return "/" + "/".join(names), node
