"""Chromium download chains on a large History database whose downloads table
has no index and repeats its ids. Completion and received bytes are gathered
once per download id, so the chain read stays fast, and the grading is the same
as reading every record of the download: completed or received bytes means
contacted, otherwise attempted."""
import contextlib
import sqlite3
import time

import pytest

from zbtriage.iocs import Indicator, IocSet
from zbtriage.modules import browser
from test_expanded_capabilities import context
from test_followup_fixes import bundle  # noqa: F401  (fixture)

# The query this replaced: one rescan of the downloads table per chain step.
OLD_QUERY = ("SELECT c.id,c.chain_index,c.url,"
             "EXISTS(SELECT 1 FROM downloads d WHERE d.id=c.id AND d.state=1),"
             "(SELECT max(d.received_bytes) FROM downloads d WHERE d.id=c.id "
             "AND typeof(d.received_bytes)='integer') "
             "FROM downloads_url_chains c ORDER BY c.id,c.chain_index")

SCHEMA = ("CREATE TABLE urls(url TEXT,title TEXT,last_visit_time INTEGER);"
          "CREATE TABLE downloads(id INTEGER,state INTEGER,received_bytes INTEGER);"
          "CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT)")


def _iocs():
    return IocSet([Indicator(v, "infrastructure", "primary", "domain", "fixture")
                   for v in ("done.invalid", "got.invalid", "none.invalid", "orphan.invalid",
                             "textbytes.invalid", "nullstate.invalid")], "fixture", None)


def _planted(db):
    """Download ids with every kind of record, each repeated."""
    rows = []
    for _ in range(3):
        rows += [(1, 0, 0), (2, 0, None), (3, 2, 0), (5, 0, "12 bytes"), (6, None, None)]
    rows += [(1, 1, 0),          # one completed record among unfinished ones
             (2, 0, 7),          # one record that received bytes
             (5, 0, -1)]         # bytes recorded as text do not count
    db.executemany("INSERT INTO downloads VALUES(?,?,?)", rows)
    db.executemany("INSERT INTO downloads_url_chains VALUES(?,?,?)", [
        (1, 0, "https://done.invalid/a"), (1, 1, "https://done.invalid/b"),
        (2, 0, "https://got.invalid/a"),
        (3, 0, "https://none.invalid/a"),
        (4, 0, "https://orphan.invalid/a"),   # no downloads record at all
        (5, 0, "https://textbytes.invalid/a"),
        (6, 0, "https://nullstate.invalid/a")])


EXPECTED = {"done.invalid": "contacted", "got.invalid": "contacted", "none.invalid": "attempted",
            "orphan.invalid": "attempted", "textbytes.invalid": "attempted", "nullstate.invalid": "attempted"}


def _contacted(row):
    # The reader's own rule, applied to either query's columns.
    return row[3] == 1 or (isinstance(row[4], int) and row[4] > 0)


def test_same_meaning_as_reading_every_record(tmp_path):
    path = tmp_path / "History"
    with contextlib.closing(sqlite3.connect(path)) as db:
        db.executescript(SCHEMA)
        _planted(db)
        db.commit()
        old = [(r[0], r[1], r[2], _contacted(r)) for r in db.execute(OLD_QUERY)]
        new = [(r[0], r[1], r[2], _contacted(r)) for r in db.execute(browser._DOWNLOAD_CHAIN_SQL)]
    assert new == old and len(new) == 7


def test_planted_downloads_are_graded_as_before(tmp_path, bundle):
    with contextlib.closing(sqlite3.connect(tmp_path / "History")) as db:
        db.executescript(SCHEMA)
        _planted(db)
        db.commit()
    for reader in (browser.run, bundle.run_browser):
        ctx = context(targets=(str(tmp_path),))
        ctx.iocs = _iocs()
        r = reader(ctx)
        assert {h.indicator: h.evidence for h in r.hits} == EXPECTED
        assert not [c for c in r.checks if not c.ran and "download-chains" in c.name]


@pytest.mark.parametrize("rows", [50000])
def test_large_unindexed_downloads_table_is_read_quickly(tmp_path, bundle, rows):
    with contextlib.closing(sqlite3.connect(tmp_path / "History")) as db:
        db.executescript(SCHEMA)
        # Every id appears twice and nothing is indexed: a per-step rescan
        # would compare 50,000 chain steps with 50,000 records each.
        half = rows // 2
        db.executemany("INSERT INTO downloads VALUES(?,0,0)", ((10 + i % half,) for i in range(rows)))
        db.executemany("INSERT INTO downloads_url_chains VALUES(?,0,?)",
                       ((10 + i % half, "https://example.org/file{}".format(i)) for i in range(rows)))
        _planted(db)
        db.commit()
    for reader in (browser.run, bundle.run_browser):
        ctx = context(targets=(str(tmp_path),))
        ctx.iocs = _iocs()
        start = time.monotonic()
        r = reader(ctx)
        assert time.monotonic() - start < 30
        assert {h.indicator: h.evidence for h in r.hits} == EXPECTED
        assert not [c for c in r.checks if not c.ran and "download-chains" in c.name]
