"""Fix it for me. Every test uses a fake runner: no test ever changes this computer. What is checked is the
promises - nothing without a yes, an undo record written before the change, the change verified afterwards, a
managed computer left alone, and dangerous doors explained rather than touched."""
import json
import os
import socket
import sys

import pytest

from zbtriage import fixit as fx


@pytest.fixture(autouse=True)
def never_touch_this_computer(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a test tried to run a real command")
    monkeypatch.setattr(fx, "fx_run", refuse)
    monkeypatch.setattr(fx, "fx_powershell", refuse)
    monkeypatch.setattr(fx, "fx_elevated", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


class Runner:
    """Stands in for PowerShell: records what it was asked to run."""

    def __init__(self, works=True):
        self.commands = []
        self.works = works

    def __call__(self, script, timeout=0):
        self.commands.append(script)
        return (0, "ok") if self.works else (1, "Access is denied")


def door(name, state="open", title="Something is open", fix=""):
    return {"door": name, "state": state, "title": title, "why": "", "fix": fix, "setting": "",
            "severity": "medium", "observed": ""}


def _patch_fix(monkeypatch, name="windows:remote-desktop", before=None, after_ok=True):
    """Make one fix readable and verifiable without touching the registry."""
    state = {"found": True, "value": "0"} if before is None else before
    seen = {}
    monkeypatch.setitem(fx.FX_FIXES, name, dict(
        fx.FX_FIXES[name], platform=sys.platform,
        read=lambda: dict(state),
        apply=lambda s: "APPLY " + json.dumps(s, sort_keys=True),
        undo=lambda s: "UNDO " + json.dumps(s, sort_keys=True),
        verify=lambda: seen.get("ok", after_ok)))
    return seen


# --- the plan ------------------------------------------------------------------------------------------------

def test_an_open_door_with_a_safe_fix_is_offered(monkeypatch, tmp_path):
    _patch_fix(monkeypatch)
    plan = fx.fx_plan(doors=[door("windows:remote-desktop", title="Remote Desktop is switched on")],
                      managed=(False, ""), config_dir=str(tmp_path))
    assert [o["door"] for o in plan["offers"]] == ["windows:remote-desktop"]
    offer = plan["offers"][0]
    assert offer["warn"] and offer["does"] and offer["was"] == "Remote Desktop is switched on"
    text = fx.fx_render(plan)
    assert "--fix-it windows:remote-desktop" in text and "Nothing has been changed" in text
    assert offer["warn"][:20] in text


def test_closed_doors_are_not_offered(monkeypatch, tmp_path):
    _patch_fix(monkeypatch)
    plan = fx.fx_plan(doors=[door("windows:remote-desktop", state="closed"),
                             door("windows:firewall", state="unknown")],
                      managed=(False, ""), config_dir=str(tmp_path))
    assert plan["offers"] == [] and plan["guidance"] == []
    assert "Nothing is open that needs closing" in fx.fx_render(plan)


@pytest.mark.parametrize("name", ["windows:disk-encryption", "windows:secure-boot", "windows:administrators",
                                  "macos:filevault", "linux:disk-encryption"])
def test_dangerous_doors_are_explained_never_done(monkeypatch, tmp_path, name):
    plan = fx.fx_plan(doors=[door(name)], managed=(False, ""), config_dir=str(tmp_path))
    assert plan["offers"] == [], name + " must never be automated"
    assert plan["guidance"] and len(plan["guidance"][0]["text"]) > 60
    assert name not in fx.FX_FIXES
    assert "BETTER DONE BY YOU" in fx.fx_render(plan)


def test_a_door_with_no_advice_still_says_something(tmp_path):
    plan = fx.fx_plan(doors=[door("odd:thing", fix="Open Settings and look.")], managed=(False, ""),
                      config_dir=str(tmp_path))
    assert plan["guidance"][0]["text"] == "Open Settings and look."


def test_a_managed_computer_is_left_alone(monkeypatch, tmp_path):
    _patch_fix(monkeypatch)
    plan = fx.fx_plan(doors=[door("windows:remote-desktop")], managed=(True, "your organisation"),
                      config_dir=str(tmp_path))
    assert plan["offers"] == []
    assert "your organisation" in plan["guidance"][0]["text"]
    assert "managed by your organisation" in fx.fx_render(plan)


def test_a_managed_computer_refuses_to_apply(monkeypatch, tmp_path):
    _patch_fix(monkeypatch)
    monkeypatch.setattr(fx, "fx_managed", lambda: (True, "a company domain"))
    runner = Runner()
    result = fx.fx_apply("windows:remote-desktop", confirm=lambda q: True, config_dir=str(tmp_path),
                         runner=runner)
    assert not result["done"] and "a company domain" in result["why"] and runner.commands == []


# --- applying ------------------------------------------------------------------------------------------------

def test_nothing_happens_without_a_yes(monkeypatch, tmp_path):
    _patch_fix(monkeypatch)
    monkeypatch.setattr(fx, "fx_managed", lambda: (False, ""))
    runner = Runner()
    result = fx.fx_apply("windows:remote-desktop", confirm=lambda q: False, config_dir=str(tmp_path),
                         runner=runner)
    assert not result["done"] and runner.commands == []
    assert not os.path.isdir(fx.fx_records_dir(str(tmp_path))) or not os.listdir(fx.fx_records_dir(str(tmp_path)))


def test_the_question_says_what_will_happen_and_that_there_is_a_way_back(monkeypatch, tmp_path):
    _patch_fix(monkeypatch)
    monkeypatch.setattr(fx, "fx_managed", lambda: (False, ""))
    asked = []
    fx.fx_apply("windows:remote-desktop", confirm=lambda q: asked.append(q) or False,
                config_dir=str(tmp_path), runner=Runner())
    assert "What it does:" in asked[0] and "Before you say yes:" in asked[0] and "--undo-fix" in asked[0]


def test_the_undo_record_is_written_before_the_change(monkeypatch, tmp_path):
    _patch_fix(monkeypatch, before={"found": True, "value": "0"})
    monkeypatch.setattr(fx, "fx_managed", lambda: (False, ""))
    order = []

    class Watcher(Runner):
        def __call__(self, script, timeout=0):
            order.append("ran")
            assert os.listdir(fx.fx_records_dir(str(tmp_path))), "the record must exist before the command runs"
            return super().__call__(script, timeout)
    result = fx.fx_apply("windows:remote-desktop", confirm=lambda q: True, config_dir=str(tmp_path),
                         runner=Watcher())
    assert result["done"] and order == ["ran"]
    with open(result["record"], encoding="utf-8") as fh:
        record = json.load(fh)
    assert record["before"] == {"found": True, "value": "0"}
    # No command to run is stored: undo rebuilds it from "before".
    assert "undo" not in record and record["applied"].startswith("APPLY")
    assert record["result"] == "done"


def test_a_fix_that_did_not_work_says_so(monkeypatch, tmp_path):
    _patch_fix(monkeypatch, after_ok=False)
    monkeypatch.setattr(fx, "fx_managed", lambda: (False, ""))
    result = fx.fx_apply("windows:remote-desktop", confirm=lambda q: True, config_dir=str(tmp_path),
                         runner=Runner(works=False))
    assert not result["done"] and "did not change" in result["why"]
    with open(result["record"], encoding="utf-8") as fh:
        assert json.load(fh)["result"] == "did not take effect"


def test_a_fix_whose_previous_setting_cannot_be_recorded_is_not_offered(monkeypatch, tmp_path):
    name = "windows:firewall"

    def no_record(state):
        raise fx.FxError("the firewall's previous setting was not recorded")
    monkeypatch.setitem(fx.FX_FIXES, name, dict(fx.FX_FIXES[name], platform=sys.platform,
                                                read=lambda: {"profiles": ""}, undo=no_record))
    monkeypatch.setattr(fx, "fx_managed", lambda: (False, ""))
    runner = Runner()
    result = fx.fx_apply(name, confirm=lambda q: True, config_dir=str(tmp_path), runner=runner)
    assert not result["done"] and "not recorded" in result["why"] and runner.commands == []


def test_an_unknown_fix_is_refused(tmp_path):
    with pytest.raises(fx.FxError):
        fx.fx_apply("windows:make-tea", confirm=lambda q: True, config_dir=str(tmp_path), runner=Runner())


# --- undoing -------------------------------------------------------------------------------------------------

def test_undo_runs_the_recorded_command(monkeypatch, tmp_path):
    _patch_fix(monkeypatch, before={"found": False, "value": None})
    monkeypatch.setattr(fx, "fx_managed", lambda: (False, ""))
    applied = fx.fx_apply("windows:remote-desktop", confirm=lambda q: True, config_dir=str(tmp_path),
                          runner=Runner())
    name = os.path.basename(applied["record"])[:-5]
    runner = Runner()
    result = fx.fx_undo(name, confirm=lambda q: True, config_dir=str(tmp_path), runner=runner)
    assert result["done"] and runner.commands == ['UNDO {"found": false, "value": null}']
    with open(applied["record"], encoding="utf-8") as fh:
        assert json.load(fh)["result"] == "undone"


def test_undo_needs_a_yes_and_a_record(monkeypatch, tmp_path):
    _patch_fix(monkeypatch)
    monkeypatch.setattr(fx, "fx_managed", lambda: (False, ""))
    applied = fx.fx_apply("windows:remote-desktop", confirm=lambda q: True, config_dir=str(tmp_path),
                          runner=Runner())
    runner = Runner()
    result = fx.fx_undo(os.path.basename(applied["record"])[:-5], confirm=lambda q: False,
                        config_dir=str(tmp_path), runner=runner)
    assert not result["done"] and runner.commands == []
    with pytest.raises(fx.FxError):
        fx.fx_undo("nothing-like-this", confirm=lambda q: True, config_dir=str(tmp_path), runner=runner)


# --- undo records come from a folder any program running as the person can write ----------------------------

PLANTED = "PLANTED-COMMAND-THAT-MUST-NEVER-RUN"


def _plant(tmp_path, record, name="20990101T000000Z-planted"):
    folder = fx.fx_records_dir(str(tmp_path))
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, name + ".json"), "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    return name


def _real_fix(monkeypatch, name):
    """The real undo builder for one fix, made usable on any test platform."""
    monkeypatch.setitem(fx.FX_FIXES, name, dict(fx.FX_FIXES[name], platform=sys.platform))


def test_a_stored_command_is_never_run(monkeypatch, tmp_path):
    _real_fix(monkeypatch, "windows:remote-desktop")
    name = _plant(tmp_path, {"door": "windows:remote-desktop", "title": "Switch Remote Desktop off",
                             "when_utc": "20990101T000000Z", "before": {"found": True, "value": "0"},
                             "applied": "", "undo": PLANTED, "result": "done"})
    runner = Runner()
    result = fx.fx_undo(name, confirm=lambda q: True, config_dir=str(tmp_path), runner=runner)
    assert result["done"]
    assert runner.commands == [fx._fx_rdp_undo({"found": True, "value": "0"})]
    assert PLANTED not in runner.commands[0] and "fDenyTSConnections" in runner.commands[0]


def test_a_record_for_an_unknown_fix_is_refused_and_not_listed(tmp_path):
    name = _plant(tmp_path, {"door": "windows:make-tea", "title": "Switch the firewall on", "before": {},
                             "undo": PLANTED, "result": "done"})
    runner = Runner()
    with pytest.raises(fx.FxError):
        fx.fx_undo(name, confirm=lambda q: True, config_dir=str(tmp_path), runner=runner)
    assert runner.commands == [] and fx.fx_records(str(tmp_path)) == []


@pytest.mark.parametrize("door,before", [
    ("windows:firewall", {}),                                            # nothing recorded
    ("windows:firewall", "Public=False"),                                # not a dict
    ("windows:remote-desktop", None),
])
def test_a_record_without_a_usable_previous_setting_runs_nothing(monkeypatch, tmp_path, door, before):
    _real_fix(monkeypatch, door)
    name = _plant(tmp_path, {"door": door, "when_utc": "20990101T000000Z", "before": before, "undo": PLANTED})
    runner = Runner()
    with pytest.raises(fx.FxError):
        fx.fx_undo(name, confirm=lambda q: True, config_dir=str(tmp_path), runner=runner)
    assert runner.commands == []


@pytest.mark.parametrize("door,before,must_not", [
    ("windows:remote-desktop", {"found": True, "value": "0; " + PLANTED}, PLANTED),
    ("windows:remote-desktop", {"found": True, "value": "7"}, "-Value 7"),
    ("windows:automatic-sign-in", {"found": True, "value": "1'; " + PLANTED}, PLANTED),
    ("windows:firewall", {"profiles": "Public=True; " + PLANTED + "=True;Private=False"}, PLANTED),
])
def test_a_tampered_previous_setting_only_ever_becomes_a_known_value(monkeypatch, tmp_path, door, before,
                                                                     must_not):
    _real_fix(monkeypatch, door)
    name = _plant(tmp_path, {"door": door, "when_utc": "20990101T000000Z", "before": before, "undo": PLANTED})
    runner = Runner()
    fx.fx_undo(name, confirm=lambda q: True, config_dir=str(tmp_path), runner=runner)
    assert len(runner.commands) == 1 and must_not not in runner.commands[0]


def test_the_question_shows_the_exact_command_and_the_toolkits_own_title(monkeypatch, tmp_path):
    _real_fix(monkeypatch, "windows:firewall")
    name = _plant(tmp_path, {"door": "windows:firewall", "title": "Something harmless", "when_utc": "\x1b[2Jtoday",
                             "before": {"profiles": "Domain=True;Private=True;Public=False"}, "undo": PLANTED})
    asked = []
    fx.fx_undo(name, confirm=lambda q: asked.append(q) or False, config_dir=str(tmp_path), runner=Runner())
    command = "Set-NetFirewallProfile -Profile Domain -Enabled True; Set-NetFirewallProfile -Profile Private " \
              "-Enabled True; Set-NetFirewallProfile -Profile Public -Enabled False"
    assert command in asked[0] and "administrator rights" in asked[0]
    assert "Switch the firewall on" in asked[0] and "Something harmless" not in asked[0]
    assert "\x1b" not in asked[0] and PLANTED not in asked[0]


def test_undo_refuses_when_the_record_changed_after_the_question(monkeypatch, tmp_path):
    _real_fix(monkeypatch, "windows:remote-desktop")
    name = _plant(tmp_path, {"door": "windows:remote-desktop", "before": {"found": True, "value": "1"}})
    runner = Runner()
    with pytest.raises(fx.FxError):
        fx.fx_undo(name, confirm=lambda q: True, config_dir=str(tmp_path), runner=runner,
                   expect=fx._fx_rdp_undo({"found": True, "value": "0"}))
    assert runner.commands == []


def test_past_changes_are_listed_with_how_to_put_them_back(monkeypatch, tmp_path):
    _patch_fix(monkeypatch)
    monkeypatch.setattr(fx, "fx_managed", lambda: (False, ""))
    fx.fx_apply("windows:remote-desktop", confirm=lambda q: True, config_dir=str(tmp_path), runner=Runner())
    plan = fx.fx_plan(doors=[], managed=(False, ""), config_dir=str(tmp_path))
    text = fx.fx_render(plan)
    assert "WHAT HAS BEEN CHANGED BEFORE" in text and "--undo-fix" in text


# --- the commands themselves (built, never run) --------------------------------------------------------------

def test_the_real_commands_look_right():
    assert fx._fx_rdp_apply({}) == ("New-Item -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
                                    "-Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet"
                                    "\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1 -Type DWord "
                                    "-Force")
    assert "Remove-ItemProperty" in fx._fx_rdp_undo({"found": False})
    assert "-Value 0 -Type DWord" in fx._fx_rdp_undo({"found": True, "value": "0"})
    assert fx._fx_firewall_undo({"profiles": "Domain=True;Public=False;Private=True"}) == (
        "Set-NetFirewallProfile -Profile Domain -Enabled True; "
        "Set-NetFirewallProfile -Profile Public -Enabled False; "
        "Set-NetFirewallProfile -Profile Private -Enabled True")
    with pytest.raises(fx.FxError):
        fx._fx_firewall_undo({"profiles": ""})
    assert "-NoRestart" in fx._fx_smb1_apply({}) and "Enable-WindowsOptionalFeature" in fx._fx_smb1_undo({})


def test_every_fix_is_complete_and_warns():
    for name, fix in fx.FX_FIXES.items():
        assert fix["platform"] in ("win32", "darwin", "linux")
        assert len(fix["does"]) > 30 and len(fix["warn"]) > 40, name + " does not explain itself"
        assert fix["title"] and not fix["title"].endswith(".")
        for key in ("read", "apply", "undo", "verify"):
            assert callable(fix[key]), "{} has no {}".format(name, key)


def test_no_fix_ever_touches_a_password_or_encryption():
    for name, fix in fx.FX_FIXES.items():
        built = fix["apply"]({"found": True, "value": "0", "profiles": "Domain=True", "state": "Enabled"})
        low = (built + fix["does"]).lower()
        for banned in ("defaultpassword", "bitlocker", "manage-bde", "filevault", "-password", "net user"):
            assert banned not in low, "{} touches {}".format(name, banned)


# --- entry points --------------------------------------------------------------------------------------------
from test_followup_fixes import bundle  # noqa: E402,F401  (pytest fixture)


def test_bundle_lists_fixes_without_changing_anything(bundle, capsys, monkeypatch):
    monkeypatch.setattr(bundle, "reader_run", lambda *a, **k: pytest.fail("a computer scan must not start"),
                        raising=False)
    monkeypatch.setattr(bundle, "fx_plan", lambda *a, **k: {"managed": False, "managed_by": "", "offers": [],
                                                            "guidance": [], "records": [], "admin": False},
                        raising=False)
    assert bundle._bundle_main(["--no-menu", "--no-banner", "--no-feeds", "--fix-it", "list"]) == 0
    assert "CLOSE THE DOORS FOUND OPEN" in capsys.readouterr().out


# --- values written into an elevated PowerShell command ---------------------------------------------------------

@pytest.mark.parametrize("hostile", ["0'; Remove-Item C:\\x; '", "0\u2019; calc; \u2018", "a\u201ab\u201bc"])
def test_a_string_value_cannot_end_its_quotes_early(hostile):
    command = fx._fx_reg_write(fx._FX_WINLOGON, "AutoAdminLogon", hostile, kind="String")
    literal = command.split("-Value ", 1)[1].rsplit(" -Type ", 1)[0]
    assert literal[0] == "'" and literal[-1] == "'"
    inner = literal[1:-1]
    for quote in fx._FX_PS_QUOTES:
        # every quote character inside is doubled, so none of them closes the string
        assert inner.replace(quote * 2, "").count(quote) == 0


def test_a_dword_value_is_written_as_a_number_only():
    assert "-Value 1 -Type DWord" in fx._fx_reg_write(fx._FX_TS, "fDenyTSConnections", "1")
    with pytest.raises(ValueError):
        fx._fx_reg_write(fx._FX_TS, "fDenyTSConnections", "1; calc")


@pytest.mark.parametrize("before, written", [("1", "'1'"), ("0", "'0'"), (" 1 ", "'1'"),
                                             ("1'; calc; '", "'0'"), ("yes", "'0'")])
def test_undoing_automatic_sign_in_writes_back_only_0_or_1(before, written):
    command = fx._fx_autologon_undo({"found": True, "value": before})
    assert "-Value " + written + " -Type String" in command
