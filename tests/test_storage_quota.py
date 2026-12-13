"""Recount a moved subtree without dropping its storage charge."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sim.storage_quota import regular_tree_bytes
from sim import storage_quota


class StorageQuotaRaceTests(unittest.TestCase):
    def test_subtree_rename_restarts_the_scan(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "live"
            original.mkdir()
            (original / "journal").write_bytes(b"native")
            walk = storage_quota.os.fwalk
            moved = False

            def concurrent_walk(*args, **kwargs):
                nonlocal moved
                if not moved:
                    moved = True
                    original.rename(root / "lost-live")
                    kwargs["onerror"](FileNotFoundError("live"))
                yield from walk(*args, **kwargs)

            with patch.object(storage_quota.os, "fwalk", concurrent_walk):
                self.assertEqual(regular_tree_bytes(root, limit=1), 6)

    def test_persistent_walk_failure_is_not_ignored(self):
        with TemporaryDirectory() as temporary:
            with patch.object(storage_quota.os, "fwalk", side_effect=FileNotFoundError) as walk:
                with self.assertRaises(FileNotFoundError):
                    regular_tree_bytes(Path(temporary))
                self.assertEqual(walk.call_count, 2)
