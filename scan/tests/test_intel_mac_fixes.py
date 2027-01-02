"""Out-of-date macOS on an Intel Mac: a fix Apple shipped only in macOS 27 or later cannot be installed there
(macOS 26 is the last version for Intel Macs), so the advice must not send the person to Software Update for it."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from zbtriage import kevdata
from zbtriage.context import ScanContext
from zbtriage.iocs import IocSet
from zbtriage.kevdata import KEV_FILE, KEV_MANIFEST, kev_fix_lines
from zbtriage.modules import exploited

ONLY_27 = [{"product": "macOS", "version": "0", "lessThan": "27.3", "lessThanOrEqual": ""}]
BOTH = [{"product": "macOS", "version": "0", "lessThan": "26.7.4", "lessThanOrEqual": ""},
        {"product": "macOS", "version": "0", "lessThan": "27.3", "lessThanOrEqual": ""}]


def _macos():
    return next(t for t in kevdata.KEV_TARGETS if t["key"] == "macos")


def _run(monkeypatch, tmp_path, version, rows, intel):
    data = json.dumps({"catalogVersion": "2027.01.02", "entries": [
        {"cve": cve, "target": "macos", "dateAdded": "2026-12-2" + str(i), "ranges": ranges}
        for i, (cve, ranges) in enumerate(rows)]}).encode("utf-8")
    (tmp_path / KEV_FILE).write_bytes(data)
    (tmp_path / KEV_MANIFEST).write_text(hashlib.sha256(data).hexdigest() + "  " + KEV_FILE + "\n")
    monkeypatch.setattr(exploited, "default_cache_dir", lambda: str(tmp_path))
    monkeypatch.setattr(exploited, "ex_installed", lambda: [(_macos(), version, None)])
    monkeypatch.setattr(exploited, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(exploited, "_ex_mac_is_intel", lambda: intel)
    return exploited.run(ScanContext(IocSet([], "x", None), emit=lambda _m: None))


def test_fix_lines_follow_the_installed_release_line():
    assert kev_fix_lines("26.5", ONLY_27) == {27}
    assert kev_fix_lines("26.5", BOTH) == {26}
    assert kev_fix_lines("27.1", BOTH) == {27}
    assert kev_fix_lines("not a version", BOTH) == set()


def test_intel_mac_is_not_sent_to_software_update_for_a_fix_it_cannot_install(monkeypatch, tmp_path):
    r = _run(monkeypatch, tmp_path, "26.5", [("CVE-2026-50001", ONLY_27)], intel=True)
    assert len(r.leads) == 1
    advice = r.leads[0].usual_reason
    assert "Intel processor cannot install" in advice and "open Software Update" not in advice
    assert "macOS 26.5 is older than the fix" in r.leads[0].what   # the fact itself is unchanged


@pytest.mark.parametrize("intel", [False, None])
def test_apple_silicon_or_unknown_keeps_the_usual_advice(monkeypatch, tmp_path, intel):
    r = _run(monkeypatch, tmp_path, "26.5", [("CVE-2026-50001", ONLY_27)], intel=intel)
    assert len(r.leads) == 1 and "open Software Update in System Settings" in r.leads[0].usual_reason


def test_intel_mac_with_a_fix_in_its_own_line_is_told_to_update(monkeypatch, tmp_path):
    r = _run(monkeypatch, tmp_path, "26.5", [("CVE-2026-50001", BOTH)], intel=True)
    assert "open Software Update in System Settings" in r.leads[0].usual_reason
    assert not any("cannot install" in n for n in r.notes)


def test_mixed_flaws_name_the_ones_updating_cannot_fix(monkeypatch, tmp_path):
    r = _run(monkeypatch, tmp_path, "26.5", [("CVE-2026-50001", BOTH), ("CVE-2026-50002", ONLY_27)], intel=True)
    assert "open Software Update in System Settings" in r.leads[0].usual_reason
    notes = [n for n in r.notes if "Intel processor cannot install" in n]
    assert notes and "CVE-2026-50002" in notes[0] and "CVE-2026-50001" not in notes[0]


def test_detection_is_never_attempted_off_a_mac(monkeypatch):
    monkeypatch.setattr(exploited, "sys", SimpleNamespace(platform="win32"))
    assert exploited._ex_mac_is_intel() is None
