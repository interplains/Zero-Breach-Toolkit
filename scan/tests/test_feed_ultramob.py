"""RobCo UltraMob indicators (mvt-project/mvt-indicators) are available without a download."""
import json
import tempfile

from zbtriage import feeds, mvtdata

SID = "mvt-ultramob"


def _ultramob_values(sets):
    return {(i.type, i.value) for s in sets for i in s.indicators if i.family == "Ultramob"}


def test_ultramob_is_a_pinned_built_in_source():
    src = next(s for s in feeds.SOURCES if s["id"] == SID)
    assert src["repo"] == "mvt-project/mvt-indicators"
    assert SID in feeds.FEED_FILE_SHA256 and SID in mvtdata.MVT_BUILTIN


def test_ultramob_values_load_offline_and_survive_the_known_good_lists():
    sets, status = feeds.cached_sets(tempfile.mkdtemp(prefix="nocache_"))
    entry = next(e for e in status["loaded"] if e["id"] == SID)
    assert entry.get("built_in") and entry["indicators"] == 12
    values = _ultramob_values(sets)
    for expected in [("app-id", "com.smart.scan"), ("app-id", "com.smart.scan.installer"),
                     ("app-id", "com.app.smart.scan"), ("app-id", "com.mkv.mobassistance"),
                     ("domain", "mobassistance.com"), ("domain", "supportassistances.com"),
                     ("domain", "dmapkcrashrepo.firebasestorage.app"),
                     ("domain", "robco-pr-cl-pvznwvtrhv.dynamic-m.com"),
                     ("ip", "80.211.135.203"),
                     ("sha256", "11dcb13f9a8a7dcc9821cf4a4bf823e23f614434fdb8ff12113b54b6111f7c39")]:
        assert expected in values


def test_ultramob_does_not_name_the_shared_hosting_services_themselves():
    sets, _status = feeds.cached_sets(tempfile.mkdtemp(prefix="nocache_"))
    hosts = {v for t, v in _ultramob_values(sets) if t == "domain"}
    assert not hosts & {"firebasestorage.app", "dynamic-m.com"}


def test_an_installed_ultramob_app_is_found_on_an_android_collection(tmp_path):
    from zbtriage.context import ScanContext
    from zbtriage.iocs import merge
    from zbtriage.modules import android
    sets, _status = feeds.cached_sets(tempfile.mkdtemp(prefix="nocache_"))
    pkgs = [{"name": "com.smart.scan.installer", "installer": "com.google.android.packageinstaller",
             "third_party": True, "system": False, "disabled": False, "uid": 1, "files": []},
            {"name": "org.wikipedia", "installer": "com.android.vending",
             "third_party": True, "system": False, "disabled": False, "uid": 2, "files": []}]
    for name, data in (("packages.json", pkgs), ("files.json", []), ("root_binaries.json", []),
                       ("acquisition.json", {"started": "2026-12-01T00:00:00Z"})):
        (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
    (tmp_path / "getprop.txt").write_text("[ro.build.version.security_patch]: [2099-01-01]\n",
                                          encoding="utf-8")
    r = android.run(ScanContext(iocs=merge(sets), emit=lambda _m: None, phone_path=str(tmp_path)))
    got = {(h.indicator, h.family, h.evidence) for h in r.hits}
    assert ("com.smart.scan.installer", "Ultramob", "on-device") in got
    assert not any(h.indicator == "org.wikipedia" for h in r.hits)
