# Creator: Felix
"""File tailing utilities for SecWatch."""

from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger(__name__)


class LogTailer:
    """Simple log follower with log rotation detection."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        poll_interval: float = 0.5,
        seek_end: bool = True,
    ) -> None:
        self.path = Path(path)
        self.poll_interval = poll_interval
        self.seek_end = seek_end
        self._stop_event = threading.Event()
        self._current_inode: Optional[int] = None

    def stop(self) -> None:
        """Signal the tailer to stop."""
        self._stop_event.set()

    def follow(self, callback: Callable[[str], None]) -> None:
        """Continuously read new lines and invoke *callback* for each line."""
        while not self._stop_event.is_set():
            try:
                with self.path.open(
                    "r",
                    encoding="utf-8",
                    errors="replace",
                ) as handle:
                    if self.seek_end:
                        handle.seek(0, os.SEEK_END)
                    self._current_inode = self._get_inode(self.path)
                    self._loop(handle, callback)
            except FileNotFoundError:
                logger.warning(
                    "Log file %s not found; retrying",
                    self.path,
                )
                time.sleep(self.poll_interval)
            except Exception:
                logger.exception(
                    "Unexpected error while tailing %s",
                    self.path,
                )
                time.sleep(self.poll_interval)

    def _loop(self, handle, callback: Callable[[str], None]) -> None:
        while not self._stop_event.is_set():
            line = handle.readline()
            if line:
                callback(line.rstrip("\n"))
                continue

            time.sleep(self.poll_interval)

            if self._should_reopen(handle):
                logger.info("Detected rotation for %s; reopening", self.path)
                break

    def _should_reopen(self, handle) -> bool:
        try:
            current_size = self.path.stat().st_size
        except FileNotFoundError:
            return True

        # Handle truncation or rotation
        if handle.tell() > current_size:
            return True

        inode = self._get_inode(self.path)
        if (
            inode is not None
            and self._current_inode is not None
            and inode != self._current_inode
        ):
            return True

        return False

    @staticmethod
    def _get_inode(path: Path) -> Optional[int]:
        try:
            return path.stat().st_ino
        except (AttributeError, FileNotFoundError):
            return None
