"""Programs the toolkit starts on Windows come from the system folder Windows
reports, never from %SystemRoot% (the account can set it for itself) and never
by a bare name (Windows searches the current folder first). When the program
is not there, nothing is started and the reason says so."""
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zbtriage import fixit as fx
from zbtriage import huntwin as hw
from zbtriage import localpaths, phoneguide

PS_TAIL = ("WindowsPowerShell", "v1.0", "powershell.exe")


def _system_folder(tmp_path, with_powershell=True):
    """A stand-in for the folder Windows reports, plus a planted copy of
    PowerShell where %SystemRoot% (and the current folder) point."""
    real = tmp_path / "reported" / "System32"
    real.mkdir(parents=True)
    if with_powershell:
        exe = real.joinpath(*PS_TAIL)
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"MZ")
    planted = tmp_path / "planted"
    (planted / "System32").joinpath(*PS_TAIL[:-1]).mkdir(parents=True)
    (planted / "System32").joinpath(*PS_TAIL).write_bytes(b"MZ planted")
    (planted / "powershell.exe").write_bytes(b"MZ planted")
    (planted / "System32" / "dsregcmd.exe").write_bytes(b"MZ planted")
    return str(real), str(planted)


@pytest.fixture
def system(tmp_path, monkeypatch):
    real, planted = _system_folder(tmp_path)
    monkeypatch.setenv("SystemRoot", planted)
    monkeypatch.chdir(planted)
    monkeypatch.setattr(fx, "windows_system32", lambda: real)
    monkeypatch.setattr(hw, "windows_system32", lambda: real)
    return real, planted


@pytest.fixture
def no_powershell(tmp_path, monkeypatch):
    real, planted = _system_folder(tmp_path, with_powershell=False)
    monkeypatch.setenv("SystemRoot", planted)
    monkeypatch.chdir(planted)
    monkeypatch.setattr(fx, "windows_system32", lambda: real)
    monkeypatch.setattr(hw, "windows_system32", lambda: real)
    return real, planted


def _recorder(monkeypatch, module, name, answer=(0, "ok")):
    calls = []

    def run(argv, *a, **k):
        calls.append(list(argv))
        return answer
    monkeypatch.setattr(module, name, run)
    return calls


# --- fix it for me ---------------------------------------------------------------------------------------------

def test_fixit_powershell_comes_from_the_reported_folder(system, monkeypatch):
    real, planted = system
    calls = _recorder(monkeypatch, fx, "fx_run")
    assert fx.fx_powershell("Get-Date") == (0, "ok")
    assert calls[0][0] == os.path.join(real, *PS_TAIL)
    assert planted not in calls[0][0]


def test_fixit_without_powershell_runs_nothing(no_powershell, monkeypatch):
    real, _planted = no_powershell
    calls = _recorder(monkeypatch, fx, "fx_run")
    code, text = fx.fx_powershell("Get-Date")
    assert code == 1 and "not found" in text and real in text and "nothing was run" in text
    assert calls == []


def test_fixit_elevation_starts_the_reported_powershell(system, monkeypatch):
    real, planted = system
    calls = _recorder(monkeypatch, fx, "fx_run")
    monkeypatch.setattr(fx.sys, "platform", "win32")
    monkeypatch.setattr(fx, "fx_is_admin", lambda: False)
    fx.fx_elevated("Set-Something")
    exe = os.path.join(real, *PS_TAIL)
    assert calls[0][0] == exe
    launcher = calls[0][-1]
    assert "-FilePath '{}'".format(exe.replace("'", "''")) in launcher and "-Verb RunAs" in launcher
    assert planted not in launcher


def test_fixit_elevation_without_powershell_asks_nothing(no_powershell, monkeypatch):
    calls = _recorder(monkeypatch, fx, "fx_run")
    monkeypatch.setattr(fx.sys, "platform", "win32")
    monkeypatch.setattr(fx, "fx_is_admin", lambda: False)
    code, text = fx.fx_elevated("Set-Something")
    assert code == 1 and "not found" in text
    assert calls == []


def test_fixit_managed_check_uses_the_reported_dsregcmd(system, monkeypatch):
    real, _planted = system
    calls = _recorder(monkeypatch, fx, "fx_run", answer=(1, ""))
    monkeypatch.setattr(fx, "fx_powershell", lambda script, timeout=0: (1, ""))
    monkeypatch.setattr(fx.sys, "platform", "win32")
    assert fx.fx_managed() == (False, "")
    assert calls[0] == [os.path.join(real, "dsregcmd.exe"), "/status"]


# --- Windows records (live channels) ---------------------------------------------------------------------------

def test_huntwin_powershell_comes_from_the_reported_folder(system, monkeypatch):
    real, planted = system
    calls = []

    def run(argv, **kw):
        calls.append(list(argv))
        return types.SimpleNamespace(returncode=0, stdout="[]", stderr="")
    monkeypatch.setattr(hw.subprocess, "run", run)
    assert hw.hw_powershell("Get-Date")[0] == 0
    assert calls[0][0] == os.path.join(real, *PS_TAIL)
    assert all(planted not in part for part in calls[0][:-1])


def test_huntwin_without_powershell_runs_nothing(no_powershell, monkeypatch):
    real, _planted = no_powershell
    calls = []
    monkeypatch.setattr(hw.subprocess, "run", lambda argv, **kw: calls.append(argv))
    code, text = hw.hw_powershell("Get-Date")
    assert code == 1 and "not found" in text and real in text
    assert calls == []


# --- the real system call ---------------------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform != "win32", reason="Windows system call")
def test_a_redirected_system_root_does_not_move_any_launcher(tmp_path, monkeypatch):
    real = localpaths.windows_system32()
    _r, planted = _system_folder(tmp_path)
    monkeypatch.setenv("SystemRoot", planted)
    assert fx._fx_ps_exe() == os.path.join(real, *PS_TAIL)
    assert hw.hw_powershell_exe() == os.path.join(real, *PS_TAIL)
    assert planted not in fx._fx_ps_exe()


@pytest.mark.skipif(os.name != "nt", reason="Windows collector layout")
def test_android_collector_path_uses_the_reported_folder(tmp_path, monkeypatch):
    from test_android_collection_adb import _run
    real = localpaths.windows_system32()
    _r, planted = _system_folder(tmp_path)
    monkeypatch.setenv("SystemRoot", planted)
    (folder, code), calls = _run(tmp_path, "win32")
    assert code == 0 and folder
    launch = [c for c in calls if c[0][-1] != "kill-server"][0]
    path = launch[1]["env"]["PATH"].split(os.pathsep)
    assert path == [launch[1]["cwd"], real]


def test_no_launcher_builds_a_path_from_system_root():
    for module in (fx, hw, phoneguide):
        with open(module.__file__, encoding="utf-8") as fh:
            source = fh.read()
        assert 'environ.get("SystemRoot"' not in source, module.__name__
        assert "environ['SystemRoot']" not in source and 'environ["SystemRoot"]' not in source
        assert 'else "powershell.exe"' not in source, module.__name__


# --- every other Windows program the toolkit starts ------------------------------------------------------------

@pytest.fixture
def reported(tmp_path, monkeypatch):
    real = str(tmp_path / "reported" / "System32")
    monkeypatch.setattr(localpaths, "windows_system32", lambda: real)
    monkeypatch.setenv("SystemRoot", str(tmp_path / "planted"))
    return real


def test_windows_program_names_full_paths(reported):
    assert localpaths.windows_program("powershell") == os.path.join(reported, *PS_TAIL)
    assert localpaths.windows_program("netsh.exe") == os.path.join(reported, "netsh.exe")
    assert localpaths.windows_program("explorer.exe") == os.path.join(os.path.dirname(reported), "explorer.exe")


def _first_argv(monkeypatch, module, name, answer):
    calls = []

    def run(argv, *a, **k):
        calls.append(list(argv))
        return answer
    monkeypatch.setattr(module, name, run)
    return calls


def test_doors_start_powershell_and_powercfg_by_full_path(reported, monkeypatch):
    from zbtriage.modules import doors
    calls = _first_argv(monkeypatch, doors, "_dr_run", (1, ""))
    doors._dr_ps("Get-Date")
    assert calls[0][0] == os.path.join(reported, *PS_TAIL)
    source = open(doors.__file__, encoding="utf-8").read()
    assert '_dr_run(["powercfg"' not in source and 'windows_program("powercfg.exe")' in source


def test_home_network_starts_powershell_by_full_path(reported, monkeypatch):
    from zbtriage import homenet
    calls = _first_argv(monkeypatch, homenet, "hn_run", (1, ""))
    monkeypatch.setattr(homenet.sys, "platform", "win32")
    homenet.hn_neighbours()
    homenet.hn_gateway()
    assert calls and all(c[0] == os.path.join(reported, *PS_TAIL) for c in calls)


def test_wifi_nearby_starts_netsh_by_full_path(reported, monkeypatch):
    from zbtriage import wifinearby
    calls = _first_argv(monkeypatch, wifinearby, "_wn_run", (0, "", ""))
    monkeypatch.setattr(wifinearby.sys, "platform", "win32")
    wifinearby.wn_scan()
    assert calls and all(c[0] == os.path.join(reported, "netsh.exe") for c in calls)


def test_iphone_backup_app_lookup_starts_powershell_by_full_path(reported, monkeypatch):
    from zbtriage import iphonebackup
    calls = _first_argv(monkeypatch, iphonebackup, "_ib_run", types.SimpleNamespace(stdout="", returncode=0))
    assert iphonebackup.ib_windows_app() is None
    assert calls[0][0] == os.path.join(reported, *PS_TAIL)
    source = open(iphonebackup.__file__, encoding="utf-8").read()
    assert '_ib_run(["explorer.exe"' not in source


def test_scheduled_tasks_are_listed_with_the_reported_schtasks(reported, monkeypatch):
    from zbtriage import startup
    calls = []

    def run(argv, **kw):
        calls.append(list(argv))
        raise OSError("fixture: not started")
    monkeypatch.setattr(startup.subprocess, "run", run)
    gaps = []
    startup._su_tasks(gaps)
    assert calls[0][0] == os.path.join(reported, "schtasks.exe")
    assert gaps and "could not be listed" in gaps[0]


def test_no_windows_program_is_started_by_a_bare_name():
    import re
    import zbtriage
    package = os.path.dirname(zbtriage.__file__)
    bare = re.compile(r'\[\s*"(powershell|pwsh|netsh|powercfg|explorer\.exe|schtasks|cmd|reg|wevtutil|'
                      r'dsregcmd|ipconfig|tasklist)(\.exe)?"\s*,')
    found = []
    for folder, _dirs, files in os.walk(package):
        for name in files:
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as fh:
                    for n, line in enumerate(fh, 1):
                        if bare.search(line):
                            found.append("{}:{}: {}".format(os.path.relpath(path, package), n, line.strip()))
    assert not found, found
