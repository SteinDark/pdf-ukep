import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import folder_prefs


class FolderPreferencesTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.local = Path(temp.name)
        env = patch.dict(os.environ, {"LOCALAPPDATA": str(self.local), "XDG_CONFIG_HOME": str(self.local)})
        env.start()
        self.addCleanup(env.stop)
        self.settings = self.local / ("PDF-UKep" if os.name=="nt" else "pdf-ukep") / "last-folders.json"

    def test_remembers_two_paths_and_changes_each_independently(self):
        source = str(self.local / "\u0412\u0445\u043e\u0434")
        output = str(self.local / "\u0420\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442")
        self.assertEqual(folder_prefs.load_paths(), ("", ""))
        folder_prefs.save_paths(source, "")
        self.assertEqual(folder_prefs.load_paths(), (source, ""))
        folder_prefs.save_paths(source, output)
        self.assertEqual(folder_prefs.load_paths(), (source, output))
        folder_prefs.save_paths("", output)
        self.assertEqual(folder_prefs.load_paths(), ("", output))

    def test_corrupt_oversized_and_invalid_fields(self):
        self.settings.parent.mkdir()
        for malformed in (b"\x80", b"not json", b"[]", b" " * 300001):
            with self.subTest(blob_prefix=malformed[:10]):
                self.settings.write_bytes(malformed)
                self.assertEqual(folder_prefs.load_paths(), ("", ""))
        output = str(self.local / "Output")
        self.settings.write_text(
            json.dumps({"source": "../wrong", "destination": output}), encoding="utf8"
        )
        self.assertEqual(folder_prefs.load_paths(), ("", output))
        folder_prefs.save_paths("https://example.test/", "\x00")
        self.assertEqual(folder_prefs.load_paths(), ("", ""))

    def test_failed_atomic_replacement_leaves_previous_preferences(self):
        source, output = str(self.local / "Source"), str(self.local / "Output")
        folder_prefs.save_paths(source, output)
        with patch("folder_prefs.os.replace", side_effect=PermissionError):
            folder_prefs.save_paths("", "")
        self.assertEqual(folder_prefs.load_paths(), (source, output))
        self.assertEqual(list(self.settings.parent.iterdir()), [self.settings])


if __name__ == "__main__":
    unittest.main()
