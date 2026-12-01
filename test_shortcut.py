import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest

import updates


@unittest.skipUnless(os.name == "nt", "Windows desktop links")
class DesktopShortcutTest(unittest.TestCase):
    def test_creates_then_replaces_without_duplicates(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            desktop = base / "Desktop"
            desktop.mkdir()
            app_dir = base / "Тест PDF [1]"
            app_dir.mkdir()
            old = app_dir / "PDF-UKep.exe"
            old.touch()
            new = app_dir / "PDF-UKep-0.13.exe"
            new.touch()
            updates.refresh_desktop_shortcut(old, desktop)
            default, = desktop.glob("*.lnk")
            self.assertEqual(default.name, "PDF-УКЭП.lnk")
            custom = default.rename(desktop / "Мой PDF.lnk")
            unrelated = desktop / "Unrelated.lnk"
            unrelated.write_bytes(b"keep")
            before = custom.read_bytes()
            updates.refresh_desktop_shortcut(new, desktop)
            self.assertEqual(set(desktop.iterdir()), {custom, unrelated})
            self.assertEqual(unrelated.read_bytes(), b"keep")
            self.assertNotEqual(custom.read_bytes(), before)
            ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            command = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + (
                "$s=(New-Object -ComObject WScript.Shell).CreateShortcut("
                + repr(str(custom)) + "); " +
                "$s | Select-Object TargetPath,WorkingDirectory,IconLocation | ConvertTo-Json -Compress")
            props = json.loads(subprocess.check_output(
                [str(ps), "-NoProfile", "-NonInteractive", "-Command", command]).decode("utf-8-sig"))
            self.assertEqual(Path(props["TargetPath"]).resolve(), new.resolve())
            self.assertEqual(Path(props["WorkingDirectory"]).resolve(), app_dir.resolve())
            icon, index = props["IconLocation"].rsplit(",", 1)
            self.assertEqual(Path(icon).resolve(), new.resolve())
            self.assertEqual(index, "0")
            newer = app_dir / "PDF-UKep-0.14.exe"
            newer.touch()
            updates.refresh_desktop_shortcut(newer, desktop)
            newer_bytes = custom.read_bytes()
            updates.refresh_desktop_shortcut(new, desktop)
            self.assertEqual(custom.read_bytes(), newer_bytes)

    def test_keeps_unrelated_file_at_default_name(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            exe = root / "PDF-UKep-0.13.exe"
            exe.touch()
            occupied = root / "PDF-УКЭП.lnk"
            occupied.write_bytes(b"keep")
            with self.assertRaises((OSError, RuntimeError)):
                updates.refresh_desktop_shortcut(exe, root)
            self.assertEqual(occupied.read_bytes(), b"keep")

    def test_ignores_arbitrary_executable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            exe = root / "other.exe"
            exe.touch()
            with self.assertRaises(ValueError):
                updates.refresh_desktop_shortcut(exe, root)
            self.assertEqual(list(root.iterdir()), [exe])

