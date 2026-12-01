import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from batchfolders import create_batch_root, ensure_branch


class DatedBatchRoot(unittest.TestCase):
    start = datetime(2026, 12, 1, 16, 5, 2)
    name = "2026-12-01_16-05-02"

    def test_uses_one_root_for_entire_batch(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp).resolve()
            batch = create_batch_root(out, self.start)
            self.assertEqual(batch, out/self.name)
            first = ensure_branch(batch, ("2026", "first"))
            second = ensure_branch(batch, ("2026", "second"))
            self.assertEqual(first.parent, second.parent)
            self.assertEqual(list(out.iterdir()), [batch])

    def test_simultaneous_batches_do_not_share_or_replace_a_directory(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp).resolve()
            (out/self.name).write_text("existing file")
            with ThreadPoolExecutor(max_workers=6) as pool:
                folders = list(pool.map(lambda _: create_batch_root(out, self.start), range(6)))
            self.assertEqual(len(set(folders)), 6)
            self.assertTrue(all(p.is_dir() and p.parent == out for p in folders))
            self.assertEqual((out/self.name).read_text(), "existing file")

    def test_requires_existing_plain_directory(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp).resolve()
            also_a_file = out/"file"
            also_a_file.touch()
            for path in (out/"missing", also_a_file, out/".."/out.name):
                with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                    create_batch_root(path, self.start)

    def test_rejects_symlink_parents_but_skips_symlink_collision(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            real = root/"real"
            real.mkdir()
            sub = real/"sub"
            sub.mkdir()
            alias = root/"alias"
            try:
                alias.symlink_to(real, target_is_directory=True)
                (real/self.name).symlink_to(sub, target_is_directory=True)
            except OSError:
                self.skipTest("Directory symlinks unavailable")
            for path in (alias, alias/"sub"):
                with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                    create_batch_root(path, self.start)
            other = create_batch_root(real, self.start)
            self.assertNotEqual(other.name, self.name)
            self.assertTrue(other.is_dir())
            self.assertFalse(any(sub.iterdir()))

    @unittest.skipUnless(os.name == 'nt', 'Windows junction test')
    def test_rejects_reparse_point_ancestors_and_skips_junction_collision(self):
        import _winapi
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            real = root/'real'
            real.mkdir()
            sub = real/'sub'
            sub.mkdir()
            alias = root/'alias'
            collision = real/self.name
            try:
                try:
                    _winapi.CreateJunction(str(real), str(alias))
                    _winapi.CreateJunction(str(sub), str(collision))
                except OSError:
                    self.skipTest('Junction creation unavailable')
                for path in (alias, alias/'sub'):
                    with self.subTest(path=path), self.assertRaises(ValueError):
                        create_batch_root(path, self.start)
                other = create_batch_root(real, self.start)
                self.assertEqual(other.name, self.name+' (2)')
                self.assertFalse(any(sub.iterdir()))
            finally:
                if collision.exists(): collision.rmdir()
                if alias.exists(): alias.rmdir()

    def test_reparse_flag_prevents_mkdir(self):
        from unittest.mock import patch
        import stat
        from types import SimpleNamespace
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            real = root/'real'
            real.mkdir()
            native_lstat = Path.lstat
            def lstat(path):
                if path == real:
                    return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400,
                                           st_dev=0, st_ino=0)
                return native_lstat(path)
            with patch.object(Path, 'lstat', lstat), self.assertRaises(ValueError):
                create_batch_root(real, self.start)
            self.assertFalse(any(real.iterdir()))
