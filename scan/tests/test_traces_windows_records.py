"""Windows records in the traces module: Defender detection counts, PowerShell
script blocks split into parts, the Win+R history time, where PowerShell is
started from, and which folders the download-origin check walks.

Changes contributed by malnwaihi (pull request #52)."""
import os
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zbtriage.modules import traces  # noqa: E402
from zbtriage.result import EV_COMMAND  # noqa: E402
from test_traces import BAD, DEF, PSL, run  # noqa: E402


class TestDefenderCounts(unittest.TestCase):
    def test_a_detection_and_its_action_are_one_find(self):
        rows = [
            {"Id": 1117, "Time": "2026-10-18T01:02:23",
             "Data": {"Threat Name": "Trojan:Win32/Fixture", "Action Name": "Quarantine"}},
            {"Id": 1116, "Time": "2026-10-18T01:02:22",
             "Data": {"Threat Name": "Trojan:Win32/Fixture"}},
        ]
        r = run(events={DEF: rows})
        lead = [l.what for l in r.leads if "different threat" in l.what][0]
        self.assertIn("'Trojan:Win32/Fixture' x1", lead)
        self.assertIn("Quarantine", lead)

    def test_an_action_record_alone_still_counts_once(self):
        rows = [{"Id": 1117, "Time": "2026-10-18T01:02:23",
                 "Data": {"Threat Name": "Trojan:Win32/Fixture", "Action Name": "Remove"}}]
        r = run(events={DEF: rows})
        lead = [l.what for l in r.leads if "different threat" in l.what][0]
        self.assertIn("'Trojan:Win32/Fixture' x1", lead)

    def test_ranking_follows_detections_not_records(self):
        rows = []
        for n in range(2):          # two detections of A, each with its action record
            rows += [{"Id": 1117, "Time": "2026-10-18T01:0{}:01".format(n), "Data": {"Threat Name": "A"}},
                     {"Id": 1116, "Time": "2026-10-18T01:0{}:00".format(n), "Data": {"Threat Name": "A"}}]
        rows += [{"Id": 1116, "Time": "2026-10-17T01:00:0{}".format(n), "Data": {"Threat Name": "B"}}
                 for n in range(3)]  # three detections of B, no action records
        r = run(events={DEF: rows})
        lead = [l.what for l in r.leads if "different threat" in l.what][0]
        self.assertIn("'B' x3; 'A' x2", lead)
