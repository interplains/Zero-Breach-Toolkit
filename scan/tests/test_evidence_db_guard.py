"""guard_evidence_db: a planted or handed-over database cannot hang a check or read through its own schema."""
import sqlite3
import time

import pytest

from zbtriage.localpaths import guard_evidence_db, open_evidence_db


def _db(tmp_path, *statements):
    path = str(tmp_path / "e.db")
    con = sqlite3.connect(path)
    for sql in statements:
        con.execute(sql)
    con.commit()
    con.close()
    return open_evidence_db(path)


def test_plain_tables_read_normally(tmp_path):
    con = _db(tmp_path, "CREATE TABLE t(x)", "INSERT INTO t VALUES (1), (2)")
    guard_evidence_db(con, 60)
    assert con.execute("SELECT count(*) FROM t").fetchone() == (2,)


def test_view_refused_unless_the_format_uses_views(tmp_path):
    con = _db(tmp_path, "CREATE TABLE t(x)", "INSERT INTO t VALUES (1)", "CREATE VIEW v AS SELECT x FROM t")
    guard_evidence_db(con, 60)
    with pytest.raises(sqlite3.DatabaseError):
        con.execute("SELECT x FROM v").fetchall()
    con2 = open_evidence_db(str(tmp_path / "e.db"))  # same file, a reader that expects views
    guard_evidence_db(con2, 60, views=True)
    assert con2.execute("SELECT x FROM v").fetchall() == [(1,)]


@pytest.mark.parametrize("views", [False, True])
def test_recursive_query_always_refused(tmp_path, views):
    con = _db(tmp_path, "CREATE VIEW forever AS WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) "
                        "SELECT x FROM n")
    guard_evidence_db(con, 60, views=views)
    started = time.monotonic()
    with pytest.raises(sqlite3.DatabaseError):
        con.execute("SELECT count(*) FROM forever").fetchall()
    with pytest.raises(sqlite3.DatabaseError):
        con.execute("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n").fetchall()
    assert time.monotonic() - started < 10


def test_time_limit_interrupts_one_slow_query(tmp_path):
    con = _db(tmp_path, "CREATE TABLE big(x)")
    con.close()
    raw = sqlite3.connect(str(tmp_path / "e.db"))
    raw.executemany("INSERT INTO big VALUES (?)", [(i,) for i in range(3000)])
    raw.commit()
    raw.close()
    con = open_evidence_db(str(tmp_path / "e.db"))
    guard_evidence_db(con, 0.5)
    started = time.monotonic()
    with pytest.raises(sqlite3.OperationalError):
        con.execute("SELECT count(*) FROM big a, big b, big c").fetchall()
    assert time.monotonic() - started < 10
