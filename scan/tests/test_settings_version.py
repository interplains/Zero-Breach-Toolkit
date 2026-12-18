"""br_settings(): a numeric "version:" line right after a settings heading must not close the table."""
import unittest

from zbtriage.bugreport import br_settings

ROW = "_id:{i} name:{n} pkg:android value:{v}"


def table(kind, user=0, version=True, rows=(("example", "1"),)):
    lines = [f"{kind} SETTINGS (user {user})"]
    if version:
        lines.append("version: 222")
    lines += [ROW.format(i=i, n=n, v=v) for i, (n, v) in enumerate(rows, 1)]
    return "\n".join(lines) + "\n"


class SettingsVersionTest(unittest.TestCase):
    def test_numeric_version_preserves_each_table(self):
        d = table("GLOBAL") + table("SECURE", rows=(("adb_wifi_enabled", "1"),)) + table("SYSTEM", rows=(("x", "y"),))
        out = br_settings(d)
        self.assertEqual(out["global"], {"example": "1"})
        self.assertEqual(out["secure"], {"adb_wifi_enabled": "1"})
        self.assertEqual(out["system"], {"x": "y"})

    def test_versioned_and_unversioned_tables_match(self):
        self.assertEqual(br_settings(table("GLOBAL")), br_settings(table("GLOBAL", version=False)))

    def test_other_user_excluded(self):
        d = table("GLOBAL") + table("GLOBAL", user=10, rows=(("other", "2"),))
        self.assertEqual(br_settings(d)["global"], {"example": "1"})

    def test_version_after_rows_still_closes(self):
        d = "GLOBAL SETTINGS (user 0)\n_id:1 name:a pkg:android value:1\nversion: 5\n_id:2 name:b pkg:android value:2\n"
        self.assertEqual(br_settings(d)["global"], {"a": "1"})

    def test_malformed_version_closes(self):
        d = "GLOBAL SETTINGS (user 0)\nversion: abc\n_id:1 name:a pkg:android value:1\n"
        self.assertEqual(br_settings(d)["global"], {})


if __name__ == "__main__":
    unittest.main()
