"""Per-run state handed to every stage."""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .findings import glob_match


class StageError(Exception):
    pass


@dataclass
class Root:
    label: str        # "source", "unpacked", ...
    path: Path
    kind: str         # "source" (a project tree) or "artifact" (unpacked binary contents)


@dataclass
class Run:
    name: str
    target: Path
    mode: str                         # "source" | "binary"
    run_dir: Path
    cfg: dict
    excludes: list[str]               # code scanners (semgrep, sonar)
    secret_excludes: list[str] = field(default_factory=list)   # gitleaks: never the project's code excludes
    source: Path | None = None        # project tree (source mode, or --source alongside a binary)
    unpack_dir: Path | None = None
    artifact_dir: Path | None = None  # a build folder scanned as-is (binary mode on a directory)
    deep: bool = False
    verbose: bool = False
    binaries: list[Path] = field(default_factory=list)   # filled by the unpack stage
    notes: list[str] = field(default_factory=list)       # free-form lines for the report
    incomplete: list[str] = field(default_factory=list)  # reasons the scan did not cover everything
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def raw(self) -> Path:
        return self.run_dir / "raw"

    @property
    def logs(self) -> Path:
        return self.run_dir / "logs"

    def roots(self) -> list[Root]:
        out = []
        if self.source:
            out.append(Root("source", self.source, "source"))
        if self.artifact_dir:
            out.append(Root("artifact", self.artifact_dir, "artifact"))
        if self.unpack_dir and self.unpack_dir.is_dir() and any(self.unpack_dir.iterdir()):
            out.append(Root("unpacked", self.unpack_dir, "artifact"))
        return out

    def code_roots(self) -> list[Root]:
        """Roots for code scanners. With real source available, skip the unpacked copy of the same code."""
        roots = self.roots()
        if any(r.kind == "source" for r in roots):
            return [r for r in roots if r.kind == "source"]
        return roots

    def rel(self, path: str | Path, root: Path) -> str:
        p = str(path)
        r = str(root).rstrip("/") + "/"
        return p[len(r):] if p.startswith(r) else p

    def excluded(self, rel_path: str) -> bool:
        return any(glob_match(rel_path, pat) for pat in self.excludes)

    def note(self, msg: str) -> None:
        with self._lock:
            self.notes.append(msg)

    def mark_incomplete(self, msg: str) -> None:
        """Record that part of the target was NOT analysed (skipped for size, timed out, unreadable).

        Shown prominently in the report and counted by the default exit-code gate."""
        with self._lock:
            self.incomplete.append(msg)
            self.notes.append(f"INCOMPLETE: {msg}")

    def log(self, msg: str) -> None:
        with self._lock:
            print(f"  {time.strftime('%H:%M:%S')}  {msg}", flush=True)

    def jobs(self) -> int:
        return max(2, (os.cpu_count() or 4) // 2)
