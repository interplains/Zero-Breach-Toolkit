"""Android module - checks an AndroidQF collection folder.

AndroidQF (Amnesty-linked, open source) copies what an ordinary phone allows over
USB debugging into a folder: the app list with each APK's fingerprint and signing
certificate, running processes, system properties, settings, a file listing, the
system services' state (dumpsys), logs, a bug report and optionally an SMS backup.
This module reads that folder - it never talks to the phone.

Findings (published indicators):
  packages    app id, APK SHA-256/SHA-1, signing-certificate SHA-1/SHA-256 (on-device)
  processes   running apps by app id - on Android a process is named after
              its app                                                  (on-device)
  properties  system property names researchers tie to spyware        (on-device)
  files       file paths and SHA-256/SHA-1 fingerprints of collected files (on-device)
  history     apps installed, updated or REMOVED, from the battery
              history - a spyware app deleted after use still shows    (device-log)
  device-logs spyware domains, IPs, app ids and file paths in the system
              services' state and logcat                               (device-log)
  crashes     crash records naming a spyware app or path                (device-log)
  forensic    the fake USB devices Cellebrite's unlocking hardware imitates,
              in the phone's own logs (Amnesty, 2025)                   (device-log)
  built-in    published phone settings and file locations that are not in
              any downloadable list (devicetraces.py)                   (on-device)
  messages    links in SMS messages, from the SMS backup                (received)

'Worth a look' - never findings. Such heuristics flag many harmless things on
ordinary phones, so powers are flagged only together with the
strongest stalkerware sign: an app installed outside any app store. Its line then
spells out what it can do (install apps, read SMS, microphone, camera, location,
notifications, accessibility, device admin, SMS listener) and when it arrived.
Phone-wide: third-party device admins, accessibility access, verification off,
wireless debugging, an insecure build, SELinux off, unlocked bootloader, root
tools, writable system partition, old security patch.

The collection's own footprint is recognised, never flagged: USB debugging (it is
needed), the ADB shell's permission records, AndroidQF's temporary folder.
"""

from __future__ import annotations

import datetime
import io
import json
import os
import re
import stat
import tarfile
import zipfile
import zlib

from ..iocs import (TYPE_ANDROID_PROP, TYPE_APP_CERT, TYPE_APP_ID, TYPE_DOMAIN, TYPE_IP,
                    TYPE_FILE_NAME, TYPE_FILE_PATH, TYPE_PROCESS, TYPE_SHA1, TYPE_SHA256, Indicator,
                    IocSet, ioc_exact_identity, ioc_path_mentioned, ios_only, watchware)
from ..devicetraces import (DT_CELLEBRITE_USB, dt_android_path_indicators,
                            dt_android_property_indicators, dt_android_usb, dt_usb_indicator)
from ..localpaths import path_problem
from ..result import EV_CONFIGURED, EV_CONTACTED, EV_DEVICE_LOG, EV_ON_DEVICE, EV_RECEIVED, EV_REFERENCED, Hit, Lead, ModuleResult
from ..result import DOOR_CLOSED, DOOR_OPEN, Door
from ..contract import sanitize_untrusted
from ..isdidata import ISDI_APP_FLAGS
from ..bugreport import BR_MAX_TEXT, BR_NOT_IN_A_BUG_REPORT, br_is_bugreport, br_to_collection

NAME = "android"

# Installers that are app stores. Anything else that installed a third-party app
# means the app was installed by hand (a 'sideloaded' APK) - worth a look.
_AN_STORES = {
    "com.android.vending",            # Google Play
    "app.grapheneos.apps",            # GrapheneOS App Store
    "org.fdroid.fdroid", "org.fdroid.basic",
    "com.aurora.store",
    "com.amazon.venezia",
    "com.sec.android.app.samsungapps",
    "com.huawei.appmarket",
    "com.hihonor.appmarket",           # Honor App Market, since the 2020 split from Huawei (issue #43)
    "com.xiaomi.market", "com.xiaomi.mipicks",
    "com.heytap.market", "com.oppo.market",
    "com.vivo.appstore", "com.bbk.appstore",
    # Samsung's own update paths: the preinstalled app updater (Clock, Calendar ...)
    # and the Galaxy Buds plugin installer. Both are system apps.
    "com.samsung.android.app.updatecenter",
    "com.samsung.accessory.budsunitemgr",
}
# Installers that fetch an app from whatever link or repository the person holding the phone adds: F-Droid
# clients other than the official one, and Obtainium. Many people get open-source apps this way, so an app they
# installed is only raised when it also holds a power stalkerware relies on; nobody's store checked it.
_AN_USER_DIRECTED_INSTALLERS = {
    "com.looker.droidify": "Droid-ify",
    "com.machiav3lli.fdroid": "Neo Store",
    "dev.imranr.obtainium": "Obtainium",
}
# Apps copied from the old phone when moving to a new one: not installed by hand.
_AN_TRANSFER_INSTALLERS = {
    "com.sec.android.easyMover",      # Samsung Smart Switch
    "com.google.android.apps.restore",  # Google "copy apps & data"
    "com.google.android.setupwizard",
}
# The collection's own footprint: the ADB shell AndroidQF works through.
_AN_FOOTPRINT_APPS = {"com.android.shell"}
_AN_MAX_LOG_BYTES = 256 * 1024 * 1024
_AN_MAX_JSON_BYTES = 64 * 1024 * 1024
_AN_MAX_FILE_LIST_BYTES = 1024 * 1024 * 1024


def _an_file_records(path):
    """Stream the large files.json array without materialising the whole list.

    Separate 1 GiB input limit; at most 4 MiB buffered per record. A damaged
    suffix raises after already-yielded records so earlier matches survive.
    """
    decoder = json.JSONDecoder()
    with _an_open(path, "r", encoding="utf-8") as fh:
        buffer, pos, total, eof = "", 0, 0, False
        def more():
            nonlocal buffer, pos, total, eof
            chunk = fh.read(65536)
            total += len(chunk.encode("utf-8"))
            if total > _AN_MAX_FILE_LIST_BYTES:
                raise ValueError("file list exceeds the 1 GiB read limit")
            buffer = buffer[pos:] + chunk
            pos, eof = 0, not chunk
            if len(buffer) > 4 * 1024 * 1024:
                raise ValueError("individual file-list record exceeds the buffer limit")
        def token():
            nonlocal pos
            while True:
                while pos < len(buffer) and buffer[pos].isspace():
                    pos += 1
                if pos < len(buffer) or eof:
                    return buffer[pos:pos + 1]
                more()
        if token() != "[":
            raise ValueError("AndroidQF could not list files on this phone, or the file list is not a JSON array")
        pos += 1
        if token() == "]":
            pos += 1
        else:
            while True:
                while True:
                    try:
                        record, end = decoder.raw_decode(buffer, pos)
                        pos = end
                        break
                    except json.JSONDecodeError:
                        if eof:
                            raise ValueError("file list is incomplete or malformed")
                        more()
                yield record
                sep = token()
                if sep == "]":
                    pos += 1
                    break
                if sep != ",":
                    raise ValueError("file list is incomplete or malformed")
                pos += 1
                if token() == "]":
                    raise ValueError("file list has a trailing comma")
        if token():
            raise ValueError("unexpected data after the file list")
_AN_MAX_BACKUP_BYTES = 512 * 1024 * 1024
_AN_MAX_SMS_BYTES = 256 * 1024 * 1024
_AN_MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024
_AN_MAX_MEMBERS = 10000
_AN_PATCH_DAYS = 180

# Powers worth naming for a sideloaded app (appops name -> plain words).
_AN_POWERS = {
    "REQUEST_INSTALL_PACKAGES": "install other apps",
    "READ_SMS": "read SMS", "RECEIVE_SMS": "receive SMS", "SEND_SMS": "send SMS",
    "RECORD_AUDIO": "use the microphone", "CAMERA": "use the camera",
    "FINE_LOCATION": "see precise location", "READ_CALL_LOG": "read the call log",
    "READ_CONTACTS": "read contacts", "SYSTEM_ALERT_WINDOW": "draw over other apps",
    "GET_USAGE_STATS": "see which apps you use", "PROJECT_MEDIA": "record the screen",
    "MANAGE_EXTERNAL_STORAGE": "read and change all your files",
    "ACCESS_RESTRICTED_SETTINGS": "had Android's restricted-settings protection switched off for it",
}
# The powers stalkerware depends on. An app holding two or more of these is named even when it came from an
# app store (some monitoring apps are published there under harmless names).
_AN_SPY_POWERS = ("has accessibility access (can read the screen)", "read all notifications",
                  "is a device admin (resists uninstalling)", "see which apps you use", "draw over other apps",
                  "record the screen")
_AN_WHY_POWERS = ("Each of these powers has ordinary uses (password managers, screen readers, parental controls, "
                  "launchers). Together they are what stalkerware needs to read your screen and messages and stay "
                  "installed. Check you recognise this app and chose to give it these powers.")
_AN_WHY_RESTRICTED = ("Since Android 13, apps installed by hand cannot get accessibility or notification access "
                      "until someone deliberately switches off a protection in the app's settings ('Allow restricted "
                      "settings'). Stalkerware installers walk the person holding the phone through exactly that.")
_AN_WHY_OWNER = ("A 'device owner' app manages the whole phone: it can install apps, see its settings and restrict "
                 "it. Work phones are set up this way. On a personal phone it should not be there.")
_AN_WHY_VPN = ("All of the phone's internet traffic goes through this app. Privacy VPNs do this on purpose; so do "
               "some monitoring apps, to watch what you browse.")
_AN_WHY_ISDI = ("Cornell University's research on intimate-partner surveillance lists this app as made to watch "
                "someone. It is not on the published spyware indicator lists, so it is a strong lead, not a finding.")
_AN_WHY_DUAL = ("These are ordinary apps with legitimate uses (family location, finding a lost phone, call "
                "recording) that are also often used to watch a partner. They are fine if you installed them and know "
                "who can see what they collect: open each one and check who it shares with. Source: Cornell ISDi.")
_AN_SAFETY = (" If you think someone installed it to watch you, removing it may alert them: if you are in danger, "
              "talk to a support service first (https://stopstalkerware.org/).")
_AN_LISTENED = {"android.provider.Telephony.SMS_RECEIVED": "listens for incoming SMS",
                "android.intent.action.NEW_OUTGOING_CALL": "watches outgoing calls",
                "android.intent.action.PHONE_STATE": "watches calls"}

_AN_WHY_SIDELOAD = ("People install apps directly for ordinary reasons (alternative launchers, "
                    "beta versions, apps not offered in their country). Stalkerware is "
                    "installed the same way. Check you recognise this app and installed it.")
_AN_WHY_USER_DIRECTED = ("This installer fetches apps from any link or repository it is given, so no app store "
                         "checked this app. Many people install open-source apps this way. Stalkerware can be put "
                         "on a phone the same way by someone who has it in their hands. Check you recognise this "
                         "app and installed it.")
_AN_WHY_ACCESS = ("Screen readers, password managers and automation apps use accessibility "
                  "access. Stalkerware relies on it to read the screen. Check you recognise "
                  "every app listed.")
_AN_WHY_ADMIN = ("Work-profile, find-my-phone and some security apps are device admins. "
                 "Stalkerware uses it so it cannot be uninstalled normally.")
_AN_WHY_ROOT = ("Some people root their phones on purpose. Rooting also lets spyware hide "
                "and survive.")
_AN_WHY_VERIFY = ("Google's app checking ('Play Protect') is off. Some people switch it off; "
                  "stalkerware installers often ask for it.")
_AN_WHY_PATCH = ("Old security updates leave known holes open. Install the latest system "
                 "update.")
_AN_WHY_WIFI_ADB = ("Wireless debugging lets a computer on the same network control the "
                    "phone. Developers use it; switch it off if you do not.")
_AN_WHY_BUILD = ("This is a debug or engineering build of Android, not a normal consumer "
                 "build. Developers use them; on an ordinary phone it means it was modified.")
_AN_WHY_SELINUX = ("Android's built-in protection (SELinux) is not enforcing. That is normal "
                   "only on modified or development phones.")
_AN_WHY_BOOT = ("The bootloader is unlocked, so the system can be replaced. People do this "
                "to install other systems; it also lets someone with the phone in hand "
                "install spyware.")
_AN_WHY_MOUNT = ("The system partition is writable, which normal phones never allow. "
                 "It usually means the phone is rooted or modified.")


# --- reading the collection ------------------------------------------------------

def _an_local_file(path):
    path = os.path.abspath(path)
    problem = path_problem(path)
    if problem:
        raise OSError("collection artifact refused: " + problem)
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise OSError("collection artifact is not a regular file")
    return path


_AN_HASHLIST_ROWS = 200000
_AN_HASHLIST_SECONDS = 600


def _an_integrity(r, folder):
    """Compare the collection with the fingerprints AndroidQF recorded while making it (hashes.csv: one
    "name,sha256" row per file, no header). A file that differs was changed or damaged afterwards, so what was read
    from it is not the phone's own record: reported as not fully checked, never as clean. Older collections have no
    list, and then nothing is said."""
    import csv
    import hashlib
    import time
    path = os.path.join(folder, "hashes.csv")
    if not os.path.lexists(path):
        return
    check = "android:collection-integrity"
    try:
        text = _an_read(path, 64 * 1024 * 1024).decode("utf-8", "strict")
        # A NUL in a line makes Python 3.8-3.10's csv reader give up on the whole file (3.11 reads it): such lines
        # are set aside first and counted as unusable entries, the same on every Python.
        lines = text.splitlines(True)
        nul_lines = sum(1 for line in lines if "\x00" in line)
        rows = list(csv.reader(io.StringIO("".join(line for line in lines if "\x00" not in line))))
    except (OSError, ValueError, csv.Error) as exc:
        r.could_not_run(check, "the collection's own list of file fingerprints (hashes.csv) could not be read: "
                        "{}".format(_an_why(exc)))
        return
    root = os.path.abspath(folder)
    deadline = time.monotonic() + _AN_HASHLIST_SECONDS
    matched, changed, missing, odd = 0, [], [], nul_lines
    # Current AndroidQF lists each file by its name inside the collection ("dumpsys.txt"); AndroidQF 1.6 and
    # older wrote the full path it walked ("/home/x/androidqf/<id>/dumpsys.txt" or a Windows path). The
    # folder part every row shares is dropped, so both read as names inside this collection.
    entries = []
    for row in rows[:_AN_HASHLIST_ROWS]:
        if not row or (len(row) == 2 and row[0].strip().lower() in ("path", "name", "file")
                       and row[1].strip().lower() in ("sha256", "hash")):
            continue            # an empty line, or a header row
        digest = row[1].strip().lower() if len(row) == 2 else ""
        parts = row[0].replace("\\", "/").strip().split("/")
        if len(row) != 2 or not re.fullmatch(r"[0-9a-f]{64}", digest) or "\x00" in row[0] or not parts[-1]:
            odd += 1
            continue
        entries.append((parts, digest))
    prefix = 0
    if entries and any(p[0] in ("", ".") or ":" in p[0] for p, _d in entries):
        dirs = [p[:-1] for p, _d in entries]
        while all(len(d) > prefix and d[prefix] == dirs[0][prefix] for d in dirs):
            prefix += 1
    for parts, digest in entries:
        rel = "/".join(parts[prefix:])
        # AndroidQF's own list (hashed while it was being written, by 1.6 and older) and its own log are not
        # records from the phone.
        if rel in ("hashes.csv", "command.log"):
            continue
        # Names come from the collection itself: only plain relative paths inside the folder are followed (no
        # drive letters or streams - "C:" would change drive on Windows - and no "..").
        if (not rel or ":" in rel or any(part in ("", ".", "..") for part in rel.split("/"))):
            odd += 1
            continue
        target = os.path.abspath(os.path.join(root, *rel.split("/")))
        if os.path.commonpath([root, target]) != root:
            odd += 1
            continue
        if time.monotonic() > deadline:
            r.could_not_run(check, "time limit reached; the remaining files were not compared with their "
                            "recorded fingerprints")
            break
        try:
            sha = hashlib.sha256()
            with _an_open(target, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    sha.update(block)
        except FileNotFoundError:
            missing.append(rel)
            continue
        except (OSError, ValueError):
            odd += 1
            continue
        if sha.hexdigest() == digest:
            matched += 1
        else:
            changed.append(rel)
    if len(rows) > _AN_HASHLIST_ROWS:
        r.could_not_run(check, "the fingerprint list is longer than this check reads; later files were not compared")
    if changed:
        r.could_not_run(check, "{} file(s) differ from the fingerprints AndroidQF recorded when it made the "
                        "collection, so they were changed or damaged afterwards: {}".format(
                            len(changed), sanitize_untrusted(", ".join(changed[:10]))[:400]))
    if missing:
        r.could_not_run(check, "{} file(s) AndroidQF listed are missing from the collection: {}".format(
            len(missing), sanitize_untrusted(", ".join(missing[:10]))[:400]))
    if odd:
        r.could_not_run(check, "{} entry(ies) of the fingerprint list could not be compared".format(odd))
    if matched and not changed and not missing:
        r.note("android: all {} files AndroidQF listed still match the fingerprints it recorded".format(matched))
    if matched or changed:
        r.ran(check)


def _an_collection_file(folder, rel):
    """A file a manifest inside the collection names ("browser_history/x/History"), as a local path inside the
    folder, or None. The name comes from the collection: no absolute paths, drive letters, streams or ".."."""
    if not isinstance(rel, str):
        return None
    rel = rel.replace("\\", "/").strip()
    if (not rel or rel.startswith("/") or ":" in rel or "\x00" in rel
            or any(part in ("", ".", "..") for part in rel.split("/"))):
        return None
    root = os.path.abspath(folder)
    target = os.path.abspath(os.path.join(root, *rel.split("/")))
    return target if os.path.commonpath([root, target]) == root else None


_AN_CHROME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
_AN_HISTORY_DATABASES = 16
_AN_HISTORY_ROWS = 2000000


def _an_chrome_time(value):
    try:
        micro = int(value)
        if micro <= 0:
            return ""
        return (_AN_CHROME_EPOCH + datetime.timedelta(microseconds=micro)).strftime("%Y-%m-%dT%H:%M:%S")
    except (TypeError, ValueError, OverflowError):
        return ""


def _an_browser_history(r, ctx, folder):
    """Chromium-family browser history AndroidQF copied from a rooted phone (browser_history/manifest.json, then
    each browser's own History database). A visit to a spyware server is contact; a name only in a search or a
    page title is a reference. AndroidQF can copy these only with root access, so most collections have none."""
    import shutil
    import sqlite3
    import tempfile
    from ..localpaths import guard_evidence_db, local_temp_dir, open_evidence_db
    from .browser import _browser_url_evidence
    check = "android:browser-history"
    manifest_path = os.path.join(folder, "browser_history", "manifest.json")
    if not os.path.lexists(manifest_path):
        return
    manifest = _an_load_json(manifest_path)
    status = manifest.get("status") if isinstance(manifest, dict) else None
    databases = manifest.get("databases") if isinstance(manifest, dict) else None
    if status == "root_unavailable":
        r.note("android: browser history was not collected: AndroidQF can copy it only from a phone with root access")
        return
    if not isinstance(databases, list):
        r.could_not_run(check, "the list of collected browser histories is not in a supported form")
        return
    if not databases:
        r.note("android: AndroidQF found no browser history it could collect")
        return
    rows_read = 0
    for entry in databases[:_AN_HISTORY_DATABASES]:
        if not isinstance(entry, dict):
            r.could_not_run(check, "an entry in the list of collected browser histories is not usable")
            continue
        name = sanitize_untrusted(str(entry.get("browser") or entry.get("package") or "browser"))[:60]
        source = _an_collection_file(folder, entry.get("archive_path"))
        if source is None:
            r.could_not_run(check, "{}: the history file's place in the collection is not usable".format(name))
            continue
        tmp = tempfile.mkdtemp(prefix="zbt_abh_", dir=local_temp_dir())
        con = None
        try:
            copy = os.path.join(tmp, "History")
            with _an_open(source, "rb") as fh, open(copy, "xb") as out:
                shutil.copyfileobj(fh, out)
            for side in entry.get("sidecars") or ():
                side_path = _an_collection_file(folder, side.get("archive_path")) if isinstance(side, dict) else None
                if side_path and side_path.endswith("-wal") and os.path.isfile(side_path):
                    with _an_open(side_path, "rb") as fh, open(copy + "-wal", "xb") as out:
                        shutil.copyfileobj(fh, out)
            con = open_evidence_db(copy)
            guard_evidence_db(con, 120)
            columns = {row[1] for row in con.execute("PRAGMA table_info(urls)")}
            if "url" not in columns:
                raise ValueError("the history has no table of visited addresses")
            wanted = ["url", "title" if "title" in columns else "NULL",
                      "last_visit_time" if "last_visit_time" in columns else "NULL"]
            query = "SELECT {} FROM urls LIMIT {}".format(", ".join(wanted), _AN_HISTORY_ROWS)
            for url, title, visit in con.execute(query):
                rows_read += 1
                try:
                    visited = visit is None or int(visit) > 0      # Chromium keeps rows with no recorded visit
                except (TypeError, ValueError, OverflowError):
                    visited = True
                for ind, grade in _browser_url_evidence(str(url or ""), ctx.iocs,
                                                        EV_CONTACTED if visited else EV_REFERENCED, str(title or "")):
                    _an_hit(r, ind, "{} history".format(name),
                            "address in the browser history: " + sanitize_untrusted(str(url or ""))[:200],
                            evidence=grade, observed=_an_chrome_time(visit))
        except (OSError, ValueError, sqlite3.Error) as exc:
            r.could_not_run(check, "{} history could not be read: {}".format(name, _an_why(exc)))
        finally:
            if con is not None:
                con.close()
            shutil.rmtree(tmp, ignore_errors=True)
    if len(databases) > _AN_HISTORY_DATABASES:
        r.could_not_run(check, "more browser histories were collected than this check reads; the rest were not "
                        "searched")
    if rows_read:
        _an_count_read(r, rows_read)
        r.ran(check)


def _an_magisk(r, folder):
    """Magisk modules (magisk_modules/manifest.json): add-ons that change the phone's system with root access.
    A lead, never a finding - people install them on their own phones."""
    path = os.path.join(folder, "magisk_modules", "manifest.json")
    if not os.path.lexists(path):
        return
    manifest = _an_load_json(path)
    modules = manifest.get("modules") if isinstance(manifest, dict) else None
    if not isinstance(modules, list):
        r.could_not_run("android:root", "the Magisk module list is not in a supported form")
        return
    names = []
    for module in modules[:200]:
        if not isinstance(module, dict):
            continue
        label = str(module.get("directory_name") or "")
        prop = _an_collection_file(folder, module.get("module_prop_path"))
        if prop:
            try:
                text = _an_read(prop, 64 * 1024).decode("utf-8", "replace")
                found = re.search(r"^name=(.+)$", text, re.M)
                if found:
                    label = "{} ({})".format(found.group(1).strip(), label) if label else found.group(1).strip()
            except (OSError, ValueError):
                pass
        if "disable" in (module.get("state_files") or ()):
            label += " - switched off"
        if label:
            names.append(sanitize_untrusted(label)[:80])
    if names:
        r.add_lead(Lead("android:root", "magisk_modules/manifest.json",
                        "Magisk modules installed (add-ons that change the phone's system with root access): "
                        + ", ".join(names)[:400], _AN_WHY_ROOT))


_AN_INIT_FILES = 500
_AN_INIT_BYTES = 1024 * 1024
_AN_WHY_INIT = ("Scripts in /system/etc/init.d run with full system rights every time the phone starts. Custom "
                "Android systems use them; on an ordinary phone there are none. Check you know who put each one "
                "there.")


def _an_init_scripts(r, ctx, folder):
    """Startup scripts AndroidQF copied from /system/etc/init.d on a phone with root access (init_scripts/).
    Listed as a lead; a spyware server or path written in one is a finding (the system was set up to use it)."""
    base = os.path.join(folder, "init_scripts")
    if not os.path.isdir(base) or os.path.islink(base):
        return
    names, skipped = [], 0
    for current, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(current, d)))
        for filename in sorted(files):
            path = os.path.join(current, filename)
            rel = os.path.relpath(path, base).replace(os.sep, "/")
            if len(names) >= _AN_INIT_FILES or os.path.islink(path):   # links are not followed out of the folder
                skipped += 1
                continue
            try:
                with _an_open(path, "rb") as fh:
                    data = fh.read(_AN_INIT_BYTES + 1)
            except OSError:
                skipped += 1
                continue
            names.append(sanitize_untrusted(rel)[:80])
            if len(data) > _AN_INIT_BYTES:
                r.could_not_run("android:root", "an init.d script is larger than this check reads; the rest of it "
                                "was not searched: {}".format(names[-1]))
                data = data[:_AN_INIT_BYTES]
            low = data.lower()
            for ind in ctx.iocs.search_bytes(low):
                _an_hit(r, ind, "init.d script " + names[-1],
                        "a startup script on the phone names it", evidence=EV_CONFIGURED)
            text = data.decode("utf-8", "replace")
            for ind in ctx.iocs.of_type(TYPE_FILE_PATH):
                if ioc_path_mentioned(ind, text):
                    _an_hit(r, ind, "init.d script " + names[-1],
                            "a startup script on the phone names this spyware path", evidence=EV_CONFIGURED)
    if skipped:
        r.could_not_run("android:root", "{} init.d script(s) were not read".format(skipped))
    if names:
        r.add_lead(Lead("android:root", "init_scripts", "startup scripts in /system/etc/init.d: "
                        + ", ".join(names)[:400], _AN_WHY_INIT))


def _an_package_users(r, folder):
    """Newer AndroidQF lists the apps of every Android user (a second user, a work profile) and records in
    package_users.json whether each user's list was collected, partial or failed. A user whose list is incomplete
    means apps there were not all compared: reported as not fully checked, never as clean."""
    path = os.path.join(folder, "package_users.json")
    if not os.path.lexists(path):
        return
    report = _an_load_json(path)
    users = report.get("users") if isinstance(report, dict) else None
    if not isinstance(users, list):
        r.could_not_run("android:packages", "the list of the phone's users is not in a supported form, so apps of "
                        "other users or a work profile may not all have been compared")
        return
    if report.get("enumeration_error"):
        r.could_not_run("android:packages", "the phone's users could not all be listed, so apps of other users or a "
                        "work profile may not have been compared")
    names = []
    for user in users[:64]:
        if not isinstance(user, dict):
            continue
        label = "{} {}".format(user.get("id"), sanitize_untrusted(str(user.get("name") or ""))[:40]).strip()
        names.append(label)
        status = user.get("inventory_status")
        if status == "partial":
            r.could_not_run("android:packages", "the app list of user {} was only partly collected, so some of its "
                            "apps were not compared".format(label))
        elif status == "failed":
            r.could_not_run("android:packages", "the app list of user {} could not be collected, so its apps were "
                            "not compared".format(label))
    if len(names) > 1:
        r.note("android: apps were listed for {} users on this phone (a second user or a work profile): {}".format(
            len(names), ", ".join(names)))


def _an_open(path, mode="r", **kwargs):
    return open(_an_local_file(path), mode, **kwargs)


def _an_exists(path):
    try:
        _an_local_file(path)
        return True
    except FileNotFoundError:
        return False


def _an_why(exc):
    """A gap reason a person can act on: no exception dump, no local path."""
    if isinstance(exc, FileNotFoundError):
        return "not in the collection"
    if isinstance(exc, OSError):
        return "could not be read ({})".format(exc.strerror or type(exc).__name__)
    return str(exc)


def _an_read(path, limit):
    with _an_open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError("collection artifact exceeds the {} byte limit".format(limit))
    return data


def _an_load_json(path):
    return json.loads(_an_read(path, _AN_MAX_JSON_BYTES).decode("utf-8"))


def _an_kv(path, sep="=", strict=False):
    out = {}
    try:
        for line in _an_read(path, _AN_MAX_JSON_BYTES).decode("utf-8", "replace").splitlines():
            key, s, value = line.partition(sep)
            if s and re.fullmatch(r"[A-Za-z0-9_.:\-]+", key.strip()):
                out[key.strip()] = value.strip()
    except (OSError, ValueError):
        if strict:
            raise
    return out


def _an_getprop(path):
    out = {}
    try:
        for line in _an_read(path, _AN_MAX_JSON_BYTES).decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line.startswith("[") and "]: [" in line and line.endswith("]"):
                key, value = line[1:-1].split("]: [", 1)
                out[key] = value
    except (OSError, ValueError):
        pass
    return out


_AN_SECTION = re.compile(r"^DUMP OF SERVICE ([^:\n]+):\n", re.M)
_AN_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_AN_SHA1_RE = re.compile(r"[0-9a-f]{40}")
# Server-pushed feature flags: dumpsys device_config, and the same flags again as
# the CONFIG table of dumpsys settings. Google ships flags whose values list
# hundreds of package names (on Pixel, apps the notification features must skip,
# among them most family-safety apps), so searching them names monitoring apps
# that were never installed. Writing a flag needs WRITE_DEVICE_CONFIG, which no
# store or sideloaded app can hold, so the flags are never a trace of an app.
# A flag value can span lines, so the whole region is skipped up to the next
# settings table or service.
_AN_CONFIG_REGIONS = (
    re.compile(rb"^DUMP OF SERVICE device_config:\r?\n.*?(?=^DUMP OF SERVICE |\Z)",
               re.M | re.S),
    re.compile(rb"^CONFIG SETTINGS \(user \d+\)\r?\n.*?"
               rb"(?=^(?:GLOBAL|SECURE|SYSTEM) SETTINGS \(user \d+\)|^DUMP OF SERVICE |\Z)",
               re.M | re.S),
)

# Per-app declaration lines of dumpsys package: the package names an app asks to
# see in its manifest <queries> (Microsoft apps list com.microsoft.familysafety),
# and the libraries it asks to use. They say what the app wants to find, not what
# is installed, so app ids are not searched in them. Domains and paths still are.
_AN_DECLARATION_LINES = re.compile(
    rb"^[ \t]*(?:queries(?:Packages|Providers|Intents)|uses(?:Optional|Static|Sdk)?Libraries)="
    rb"[^\n]*", re.M)

# Lists of app names a phone maker builds into a system service. Samsung's window
# service prints the apps exempt from its background-activity-start notifier
# (mExemptPackageBySCA), MMGuardian among them, on phones where none of them was
# ever installed. The list is the service's own state, not a record of an app, so
# app ids are not searched in its entries. Only the header and the lines that hold
# nothing but a package name are left out; whatever follows is still searched.
_AN_VENDOR_APP_LISTS = re.compile(
    rb"^[ \t]*mExemptPackageBySCA packages:[ \t\r]*\n"
    rb"(?:[ \t]+[A-Za-z0-9_.]+[ \t\r]*(?:\n|\Z))+", re.M)


# dumpsys prints this when a service did not finish its dump in time (AOSP frameworks/native/cmds/dumpsys). What
# that service recorded is then cut short, so the checks built on it are reported as incomplete, never as clean.
_AN_DUMP_TIMEOUT = re.compile(r"^\*\*\* SERVICE '([^'\n]{1,200})' DUMP TIMEOUT \(\d+ ?ms\) EXPIRED \*\*\*", re.M)
_AN_TIMEOUT_CHECK = {"package": "android:packages", "appops": "android:packages",
                     "accessibility": "android:packages", "device_policy": "android:packages",
                     "deviceidle": "android:packages", "batterystats": "android:history"}


def _an_dump_timeouts(r, text):
    for service in sorted(set(_AN_DUMP_TIMEOUT.findall(text))):
        r.could_not_run(_AN_TIMEOUT_CHECK.get(service, "android:device-logs"),
                        "the phone's record of {} timed out while it was being collected, so it may be "
                        "incomplete".format(sanitize_untrusted(service)[:80]))


def _an_sections(text):
    """dumpsys output split into {service name: body}."""
    text = text.replace("\r\n", "\n")
    out = {}
    marks = list(_AN_SECTION.finditer(text))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        out[m.group(1).strip()] = text[m.end():end]
    return out


def _an_install_times(package_section):
    """{app id: firstInstallTime} from dumpsys package."""
    out, current = {}, None
    for line in package_section.splitlines():
        m = re.match(r"\s*Package \[([^\]]+)\]", line)
        if m:
            current = m.group(1)
            continue
        m = re.match(r"\s*firstInstallTime=(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", line)
        if m and current and current not in out:
            out[current] = m.group(1).replace(" ", "T")
    return out


def _an_receivers(package_section):
    """{app id: {intent action}} for the actions in _AN_LISTENED, from the
    Receiver Resolver Table only (the Activity table lists screens, not
    listeners)."""
    start = package_section.find("Receiver Resolver Table:")
    if start < 0:
        return {}
    end = package_section.find("Resolver Table:", start + 10)
    block = package_section[start:end if end > 0 else len(package_section)]
    out, action = {}, None
    for line in block.splitlines():
        m = re.match(r"\s+([\w.]+):\s*$", line)
        if m and "." in m.group(1):
            action = m.group(1)
            continue
        m = re.match(r"\s+[0-9a-f]+ ([\w.]+)/", line)
        if m and action in _AN_LISTENED:
            out.setdefault(m.group(1), set()).add(action)
    return out


def _an_appops(section):
    """{app id: {ops in allow mode}} from dumpsys appops."""
    out, current = {}, None
    for line in section.splitlines():
        m = re.match(r"\s*Package ([\w.]+):\s*$", line)
        if m:
            current = m.group(1)
            continue
        if re.match(r"\s*Uid ", line):
            current = None
            continue
        m = re.match(r"\s+([A-Z_]+) \((allow|foreground)", line)
        if m and current:
            out.setdefault(current, set()).add(m.group(1))
    return out


def _an_owners(section):
    """[(kind, app id)] for device owner / profile owner apps in dumpsys device_policy."""
    out = []
    for kind, block in re.findall(r"(Device Owner|Profile Owner)[^\n]*\n((?:[ \t]+[^\n]*\n){1,12})", section):
        m = re.search(r"admin=ComponentInfo\{([\w.]+)/", block)
        if m:
            out.append((kind.lower(), m.group(1)))
    return out


def _an_battery_exempt(section):
    """Apps the user exempted from battery optimisation (dumpsys deviceidle 'user,' whitelist entries)."""
    return set(re.findall(r"^\s*user,([\w.]+),\d+", section, re.M))


def _an_days_before(installed, started):
    """Whole days between an app's first install and the collection, or None."""
    import datetime
    try:
        a = datetime.datetime.fromisoformat(str(installed)[:19])
        b = datetime.datetime.fromisoformat(str(started)[:19])
    except ValueError:
        return None
    days = (b - a).days
    return days if 0 <= days < 3650 else None


def _an_device_admins(section):
    start = section.find("Enabled Device Admins")
    if start < 0:
        return set()
    admins = set()
    for line in section[start:].splitlines()[1:]:
        if re.match(r"\s{4}m[A-Z]", line):
            break
        m = re.match(r"\s{2,}([\w.]+)/[\w.$]+:?\s*$", line)
        if m:
            admins.add(m.group(1))
    return admins


def _an_battery_changes(section):
    """[(verb, app id, period end)] from the battery history's daily package
    changes. A removed app is listed here after it is gone from the phone."""
    out, period = [], ""
    for line in section.splitlines():
        m = re.match(r"\s*Daily from (\S+) to (\S+):", line)
        if m:
            raw = m.group(2)
            period = (raw[:10] + "T" + raw[11:].replace("-", ":")) if len(raw) >= 19 else ""
            continue
        # AOSP BatteryStats.dumpDailyPackageChanges: "Update <pkg> vers=<n>" or
        # "Uninstall <pkg>". An uninstall row has no version and there is no
        # install row (a first install is printed as an update).
        m = re.match(r"\s*Update ([\w.]+) vers=", line)
        if m:
            out.append(("Update", m.group(1), period))
            continue
        m = re.match(r"\s*Uninstall ([\w.]+)(?: vers=\d+)?\s*$", line)
        if m:
            out.append(("Uninstall", m.group(1), period))
    return out


def _an_varint(data, pos):
    value = shift = 0
    while True:
        if pos >= len(data) or shift > 63:
            raise ValueError("truncated protobuf varint")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7


def _an_pb_tombstone(head):
    """(timestamp, command line) read from the start of a Tombstone protobuf.

    Field numbers are AOSP debuggerd/proto/tombstone.proto (android13): 4 is
    `string timestamp`, 9 is `repeated string command_line`. Only the top-level
    fields are walked, within the bytes given, so words inside nested messages
    (log buffers, open files) can never be taken for the command line. A field
    that runs past the bytes ends the walk: the later fields are the large ones.
    Raises ValueError for anything that is not well-formed protobuf."""
    pos, stamp, parts, fields = 0, "", [], 0
    while pos < len(head) and fields < 512:
        fields += 1
        key, pos = _an_varint(head, pos)
        number, wire = key >> 3, key & 7
        if number == 0:
            raise ValueError("invalid protobuf field number")
        if wire == 0:
            _value, pos = _an_varint(head, pos)
        elif wire == 1:
            pos += 8
        elif wire == 5:
            pos += 4
        elif wire == 2:
            size, pos = _an_varint(head, pos)
            if pos + size > len(head):
                break
            if number == 4:
                stamp = head[pos:pos + size].decode("utf-8", "replace")
            elif number == 9:
                parts.append(head[pos:pos + size].decode("utf-8", "replace"))
            pos += size
        else:
            raise ValueError("unsupported protobuf wire type")
        if pos > len(head):
            raise ValueError("truncated protobuf field")
    return stamp, " ".join(parts).strip()


def _an_text_tombstone(head):
    """(timestamp, identity) from a text tombstone. Android 12 and later print
    `Cmdline: <command line>`; Android 11 and older print only
    `pid: N, tid: N, name: X  >>> <process> <<<`."""
    ts = re.search(r"^Timestamp: (\S+ \S+)", head, re.M)
    cmd = re.search(r"^Cmdline: (.+)$", head, re.M)
    if cmd:
        identity = cmd.group(1).strip()
    else:
        named = re.search(r"^pid: \d+, tid: \d+, name: .*?  >>> (.+?) <<<\s*$", head, re.M)
        identity = named.group(1).strip() if named else ""
    return (ts.group(1) if ts else ""), identity


# What reading one damaged zip member can raise. LZMA-compressed members raise lzma.LZMAError; a Python built
# without lzma cannot open them at all (NotImplementedError), so the name is only added where it exists.
try:
    import lzma as _an_lzma
    _AN_MEMBER_ERRORS = (OSError, EOFError, zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError,
                         ValueError, _an_lzma.LZMAError)
except ImportError:  # pragma: no cover - Python built without lzma
    _AN_MEMBER_ERRORS = (OSError, EOFError, zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError,
                         ValueError)


def _an_tombstones(folder):
    """[(name, timestamp, identity)] of crash records in bugreport.zip, one per
    tombstone: a text record and its `.pb` twin (same tombstone_NN) are one.
    An empty identity means the record could not be read."""
    path = os.path.join(folder, "bugreport.zip")
    if not _an_exists(path):
        return None
    from ..bugreport import ZIP_MAX_DIRECTORY, ZIP_MAX_ENTRIES, zip_directory
    try:
        listing = zip_directory(path)
    except OSError:
        listing = None
    if listing and (listing[0] > ZIP_MAX_ENTRIES or listing[1] > ZIP_MAX_DIRECTORY):
        raise OSError("the bug report's list of contents is too large to read safely")
    found = {}
    try:
        with _an_open(path, "rb") as source, zipfile.ZipFile(source) as z:
            for name in z.namelist():
                m = re.search(r"tombstones/(tombstone_\d+)(\.pb)?$", name)
                if not m:
                    continue
                try:
                    # One damaged member (a bad CRC, broken compressed data, an unsupported method) costs only
                    # that record: it is counted as unreadable, and the other crash records are still read.
                    with z.open(name) as member:
                        raw = member.read(8192)
                except _AN_MEMBER_ERRORS:
                    raw = None
                try:
                    if raw is None:
                        ts, identity = "", ""
                    elif m.group(2):
                        ts, identity = _an_pb_tombstone(raw)
                    else:
                        ts, identity = _an_text_tombstone(raw.decode("utf-8", "replace"))
                except ValueError:
                    ts, identity = "", ""
                key = name[:m.start(2)] if m.group(2) else name
                previous = found.get(key)
                if previous is None or (identity and not previous[2]):
                    found[key] = (name, ts[:19].replace(" ", "T"), identity)
    except (OSError, zipfile.BadZipFile, KeyError, RuntimeError):
        return None
    return list(found.values())


def _an_inflate(data, limit):
    inflater = zlib.decompressobj()
    raw = inflater.decompress(data, limit + 1)
    if len(raw) > limit or not inflater.eof or inflater.unconsumed_tail:
        raise ValueError("compressed data is incomplete or exceeds the size limit")
    return raw


def _an_sms_from_backup(path, password=""):
    """(messages, problem). Reads an unencrypted Android backup (.ab) of the
    telephony provider: header lines, then (optionally zlib) a tar holding
    *_sms_backup and *_mms_backup files, each zlib-compressed JSON."""
    try:
        data = _an_read(path, _AN_MAX_BACKUP_BYTES)
    except (OSError, ValueError) as exc:
        return [], "SMS backup: {}".format(_an_why(exc))
    if not data:
        return [], ("the SMS backup is empty - the phone did not provide one (AndroidQF asks "
                    "for it during collection)")
    parts = data.split(b"\n", 4)
    if len(parts) < 5 or parts[0] != b"ANDROID BACKUP":
        return [], "the SMS backup is not an Android backup file"
    compressed, encryption, body = parts[2].strip(), parts[3].strip(), parts[4]
    if compressed not in (b"0", b"1"):
        return [], "the SMS backup has an unsupported compression header"
    if parts[1].strip() not in (b"1", b"2", b"3", b"4", b"5"):
        return [], "unsupported Android backup version"
    if encryption.lower() != b"none":
        if encryption != b"AES-256":
            return [], "unsupported SMS backup encryption"
        try:
            from ..backupcrypto import backup_android_decrypt
            body = backup_android_decrypt(body, password)
        except (ValueError, UnicodeError) as exc:
            return [], "encrypted SMS backup: " + _an_why(exc)
    try:
        if compressed == b"1":
            # Bounded: a hostile backup must not expand without limit.
            body = _an_inflate(body, _AN_MAX_ARCHIVE_BYTES)
        # The Android wrapper already handled compression. Never auto-detect an
        # inner compressed tar: skipping a non-SMS member could expand gigabytes.
        archive = tarfile.open(fileobj=io.BytesIO(body), mode="r:")
    except (zlib.error, tarfile.TarError, EOFError, OSError, ValueError) as exc:
        return [], "the SMS backup could not be unpacked (cut short or damaged): {}".format(exc)
    messages = []
    problems, found, expanded = [], 0, 0
    try:
        with archive:
            for index, member in enumerate(archive):
                if index >= _AN_MAX_MEMBERS:
                    problems.append("archive member limit reached")
                    break
                if not member.isfile() or not member.name.endswith(("_sms_backup", "_mms_backup")):
                    continue
                mms = member.name.endswith("_mms_backup")
                found += 1
                try:
                    if member.size > _AN_MAX_SMS_BYTES:
                        raise ValueError("SMS member exceeds the size limit")
                    with archive.extractfile(member) as fh:
                        raw = fh.read(_AN_MAX_SMS_BYTES + 1)
                    if not raw.lstrip().startswith((b"[", b"{")):
                        raw = _an_inflate(raw, _AN_MAX_SMS_BYTES)
                    expanded += len(raw)
                    if expanded > _AN_MAX_SMS_BYTES:
                        problems.append("total SMS data exceeds the size limit")
                        break
                    rows = json.loads(raw.decode("utf-8"))
                    if not isinstance(rows, list):
                        raise ValueError("SMS data must be a list")
                    for row in rows:
                        if mms and isinstance(row, dict):
                            # MMS keeps its text in mms_body and its folder in
                            # msg_box (1 = inbox, as SMS type 1). A picture-only
                            # MMS has no text; its attachments are not opened.
                            if row.get("mms_body") is None:
                                continue
                            row = dict(row, body=row.get("mms_body"), type=row.get("msg_box"), _mms=True)
                        if isinstance(row, dict) and isinstance(row.get("body"), str):
                            messages.append(row)
                        else:
                            problems.append("invalid SMS record")
                except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error) as exc:
                    problems.append("an SMS member could not be read: {}".format(exc))
    except (tarfile.TarError, EOFError, OSError) as exc:
        problems.append("SMS archive incomplete: {}".format(exc))
    if not found:
        problems.append("no supported SMS data in the backup")
    return messages, "; ".join(dict.fromkeys(problems))[:1000]


def _an_count_read(r, n):
    """Count usable records parsed, for the report's "was anything read" test.
    A file that is merely present, or a valid empty list, adds nothing."""
    if n > 0:
        r.submetrics["phone_records_read"] = r.submetrics.get("phone_records_read", 0) + n


def _an_hit(r, ind, location, detail, evidence=EV_ON_DEVICE, observed=""):
    r.add_hit(Hit(indicator=ind.value, location=location, detail=detail, tier=ind.tier,
                  confidence=ind.confidence, source=ind.source, evidence=evidence,
                  observed=observed, family=ind.family, kind=ind.type))


def _an_app_id_set(ctx):
    """App-id and file-path indicators as a searchable set: package names and
    paths follow the same boundary rules as domain names, so the fast matcher
    can find them in free text. Values map back to the original indicators."""
    originals = {}
    shadow = []
    for kind in (TYPE_APP_ID,):
        for ind in ctx.iocs.of_type(kind):
            if ios_only(ind):
                continue        # an iPhone bundle id, not an Android package
            if "." in ind.value and ind.value not in originals:
                originals[ind.value] = ind
                shadow.append(Indicator(ind.value, ind.tier, ind.confidence, TYPE_DOMAIN,
                                        ind.source, ind.family))
    return (IocSet(shadow, "app ids", None) if shadow else None), originals


# --- checks ----------------------------------------------------------------------

def _an_packages(r, ctx, folder, info):
    path = os.path.join(folder, "packages.json")
    try:
        packages = _an_load_json(path)
    except (OSError, ValueError) as exc:
        r.could_not_run("android:packages", "app list: {}".format(_an_why(exc)))
        return []
    if not isinstance(packages, list):
        r.could_not_run("android:packages", "app list must be a JSON list")
        return []
    iocs = ctx.iocs
    # App files whose fingerprint or signing certificate is missing or malformed
    # are not compared at all; counting them keeps that from reading as checked.
    # A certificate indicator is a SHA-256 or a SHA-1 digest, and an app file
    # covers only the digests it actually records, so each is counted apart.
    # The same holds for the file's own fingerprint (SHA-256, and SHA-1 for the
    # publishers that give only that).
    fp = {"files": 0, "no_hash": 0, "no_sha1": 0, "no_cert_sha256": 0, "no_cert_sha1": 0,
          "no_files": 0, "builtin_no_hash": 0, "builtin_no_sha1": 0,
          "builtin_no_cert_sha256": 0, "builtin_no_cert_sha1": 0}
    valid = 0
    dual_use = []
    for pkg in packages:
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str) or not pkg["name"]:
            r.could_not_run("android:packages", "an app record has no valid package name")
            continue
        valid += 1
        name = str(pkg.get("name") or "")
        where = "app {}".format(name)
        ind = iocs.lookup_typed(TYPE_APP_ID, name)
        if ind and ios_only(ind):
            ind = None
        if ind:
            if ind.tier == "stalkerware" and watchware(ind):
                detail = ("a monitoring app that does not hide itself is installed: {}{} - "
                          "often a family-safety app".format(
                              name, " ({})".format(ind.family) if ind.family else ""))
            elif ind.tier == "stalkerware":
                detail = ("a phone-monitoring app is installed: {}{} - some are sold as "
                          "family-safety apps".format(
                              name, " ({})".format(ind.family) if ind.family else ""))
            else:
                detail = "an app the researchers name is installed: " + name
            _an_hit(r, ind, where, detail, observed=info["installed"].get(name, ""))
        files = pkg.get("files")
        if not isinstance(files, list) or not files:
            # No app file recorded: neither fingerprint check covered this app.
            # Some built-in components legitimately have none (Android 15's
            # com.android.privatespace), so only a user-installed app counts.
            if pkg.get("third_party"):
                fp["no_files"] += 1
            files = []
        # Built-in apps on the read-only system partitions are reported as a
        # note: collections commonly omit their certificates.
        prefix = "builtin_" if pkg.get("system") else ""
        for f in files:
            fp["files"] += 1
            if not isinstance(f, dict):
                fp[prefix + "no_hash"] += 1
                fp[prefix + "no_sha1"] += 1
                fp[prefix + "no_cert_sha256"] += 1
                fp[prefix + "no_cert_sha1"] += 1
                continue
            apk = str(f.get("path") or "")
            sha = str(f.get("sha256") or "").lower()
            if not _AN_SHA256_RE.fullmatch(sha):
                fp[prefix + "no_hash"] += 1
            ind = iocs.lookup_typed(TYPE_SHA256, sha) if sha else None
            if ind:
                _an_hit(r, ind, "{} ({})".format(where, apk),
                        "this app's file has the fingerprint of a published sample")
            sha1 = str(f.get("sha1") or "").lower()
            if not _AN_SHA1_RE.fullmatch(sha1):
                fp[prefix + "no_sha1"] += 1
                sha1 = ""
            ind = iocs.lookup_typed(TYPE_SHA1, sha1) if sha1 else None
            if ind:
                _an_hit(r, ind, "{} ({})".format(where, apk),
                        "this app's file has the SHA-1 fingerprint of a published sample")
            cert = f.get("certificate") if isinstance(f.get("certificate"), dict) else {}
            for key, pattern in (("Sha256", _AN_SHA256_RE), ("Sha1", _AN_SHA1_RE)):
                value = str(cert.get(key) or "").replace(":", "").lower()
                if not pattern.fullmatch(value):
                    fp[prefix + "no_cert_" + key.lower()] += 1
                ind = iocs.lookup_typed(TYPE_APP_CERT, value) if value else None
                if ind:
                    _an_hit(r, ind, where, "this app is signed with a certificate the "
                            "researchers tie to spyware ({})".format(key.upper()))
        installer = str(pkg.get("installer") or "")
        if pkg.get("third_party"):
            _an_app_audit(r, name, where, installer, info)
            # Cornell ISDi research list (MIT): apps used for partner surveillance. Indicator hits above win.
            flag = ISDI_APP_FLAGS.get(name.lower())
            if flag in ("stalkerware", "spyware") and not ind:
                r.add_lead(Lead("android:packages", where,
                                "app listed as {} by Cornell's intimate-partner-surveillance research: {}".format(
                                    flag, name), _AN_WHY_ISDI + _AN_SAFETY, info["installed"].get(name, "")))
            elif flag == "dual-use" and not ind:
                dual_use.append(name)
    if not valid:
        # No real phone has no apps: an empty or all-invalid list means the list
        # was not recorded, and nothing about the apps was compared.
        r.could_not_run("android:packages", "the app list holds no usable app record"
                        if packages else "the app list is empty; no real phone has no apps")
        return []
    r.checked += len(packages)
    r.submetrics["android_apps"] = len(packages)
    _an_count_read(r, valid)
    r.ran("android:packages")
    if dual_use:
        r.add_lead(Lead("android:packages", "{} app{}".format(len(dual_use), "" if len(dual_use) == 1 else "s"),
                        "app{} that can also be used to watch someone (location sharing, call recording, tracking): "
                        "{}".format("" if len(dual_use) == 1 else "s", ", ".join(sorted(dual_use))), _AN_WHY_DUAL))
    _an_management(r, info)
    _an_fingerprint_coverage(r, iocs, fp)
    return packages


def _an_app_powers(name, info):
    """Plain-words list of the powers one app holds, from app-ops, receivers and the special-access settings."""
    ops = info["appops"].get(name, ())
    powers = sorted({_AN_POWERS[op] for op in ops if op in _AN_POWERS and op != "ACCESS_RESTRICTED_SETTINGS"})
    powers += sorted({_AN_LISTENED[a] for a in info["receivers"].get(name, ())})
    if name in info["notification"]:
        powers.append("read all notifications")
    if name in info["accessibility"]:
        powers.append("has accessibility access (can read the screen)")
    if name in info["admins"]:
        powers.append("is a device admin (resists uninstalling)")
    if name in info.get("battery", ()):
        powers.append("run in the background without battery limits")
    return powers


def _an_app_audit(r, name, where, installer, info):
    """One user-installed app: installed by hand, or holding the powers stalkerware needs."""
    powers = _an_app_powers(name, info)
    spy = [p for p in powers if p in _AN_SPY_POWERS]
    when = info["installed"].get(name, "")
    days = _an_days_before(when, info.get("started", ""))
    age = " - installed {} day{} before this check".format(days, "" if days == 1 else "s") \
        if days is not None and days <= 60 else ""
    restricted = "ACCESS_RESTRICTED_SETTINGS" in info["appops"].get(name, ())
    directed = _AN_USER_DIRECTED_INSTALLERS.get(installer)
    sideloaded = installer not in _AN_STORES and installer not in _AN_TRANSFER_INSTALLERS and not directed
    if directed and spy:
        text = "app installed through {} (installs from any link or repository it is given): {}{}; it can: {}".format(
            directed, name, age, ", ".join(powers))
        why = _AN_WHY_USER_DIRECTED
        if restricted:
            text += "; Android's protection against exactly this was switched off for it"
            why = _AN_WHY_RESTRICTED + " " + why
        r.add_lead(Lead("android:packages", where, text, why + _AN_SAFETY, when))
    elif sideloaded:
        text = "app installed outside an app store: {} (installed by: {}){}".format(name, installer or "unknown", age)
        if powers:
            text += "; it can: " + ", ".join(powers)
        why = _AN_WHY_SIDELOAD
        if restricted and spy:
            text += "; Android's protection against exactly this was switched off for it"
            why = _AN_WHY_RESTRICTED + " " + _AN_WHY_SIDELOAD
        if spy:
            why += _AN_SAFETY
        r.add_lead(Lead("android:packages", where, text, why, when))
    elif len(spy) >= 2 and not directed:
        source = "copied from the old phone" if installer in _AN_TRANSFER_INSTALLERS else "from an app store"
        text = "app with the powers stalkerware needs: {} ({}){}; it can: {}".format(name, source, age,
                                                                                    ", ".join(powers))
        r.add_lead(Lead("android:packages", where, text, _AN_WHY_POWERS + _AN_SAFETY, when))


def _an_management(r, info):
    """Phone-wide control: a device or profile owner app, and an always-on VPN app."""
    for kind, owner in info.get("owners", ()):
        r.add_lead(Lead("android:packages", "app {}".format(owner),
                        "this phone has a {} app: {} - it can manage the phone".format(kind, owner), _AN_WHY_OWNER))
    vpn = info.get("vpn", "")
    if vpn:
        r.add_lead(Lead("android:packages", "app {}".format(vpn),
                        "all internet traffic is set to go through this app's VPN: {}".format(vpn), _AN_WHY_VPN))


def _an_fingerprint_coverage(r, iocs, fp):
    """Report app files that could not be compared by fingerprint or signing
    certificate, for the indicator kinds that are actually loaded. Missing data
    for user-installed apps is a gap; for built-in apps it is a note."""
    r.submetrics["android_app_files"] = fp["files"]
    without = " and {} user-installed app(s) listed no app file".format(fp["no_files"]) if fp["no_files"] else ""
    certs = {len(i.value) for i in iocs.of_type(TYPE_APP_CERT)}
    # Only the digest kinds that are loaded need to be present.
    for name, size in (("sha256", 64), ("sha1", 40)):
        if size not in certs:
            fp["no_cert_" + name] = fp["builtin_no_cert_" + name] = 0
    fp["no_cert"] = max(fp["no_cert_sha256"], fp["no_cert_sha1"])
    fp["builtin_no_cert"] = max(fp["builtin_no_cert_sha256"], fp["builtin_no_cert_sha1"])
    needed = " and ".join(name for name, size in (("SHA-256", 64), ("SHA-1", 40)) if size in certs)
    # The file fingerprint works the same way: only the digest kinds that are loaded count.
    samples = [(name, key) for name, key, kind in (("SHA-256", "no_hash", TYPE_SHA256),
                                                   ("SHA-1", "no_sha1", TYPE_SHA1))
               if iocs.of_type(kind)]
    fp["no_fp"] = max([fp[key] for _name, key in samples] or [0])
    fp["builtin_no_fp"] = max([fp["builtin_" + key] for _name, key in samples] or [0])
    for loaded, check, missing, what, against in (
            (bool(samples), "android:app-fingerprints", "no_fp",
             "valid " + " and ".join(name for name, _key in samples) + " fingerprint",
             "published spyware sample fingerprints"),
            (bool(iocs.of_type(TYPE_APP_CERT)), "android:app-certificates", "no_cert",
             "signing-certificate " + (needed or "fingerprint"),
             "certificates tied to spyware")):
        if not loaded:
            continue
        if fp["builtin_" + missing]:
            r.note("{}: {} built-in app file(s) on the system partitions had no {} in the "
                   "collection and were not compared with {}".format(
                       check, fp["builtin_" + missing], what, against))
        if fp[missing] or fp["no_files"]:
            r.could_not_run(check, "{} user-installed app file record(s) had no {}{}; those apps "
                            "were not compared with {}".format(fp[missing], what, without, against))
        elif not fp["files"]:
            # Not one app file record in the whole list: nothing could be compared.
            # (Built-in apps that merely lack a certificate stay a note: collections
            # commonly omit those, and a phone with no user-installed apps is normal.)
            r.could_not_run(check, "the collection records no app files; nothing was compared with {}".format(
                against))
        else:
            r.ran(check)


def _an_processes(r, ctx, folder):
    """On Android a process is named after its app, so app-id indicators are
    compared with running processes ('com.spy.app' or 'com.spy.app:remote').

    Process-NAME indicators are deliberately not compared: every published one
    (83 as of 2026-10-25: Amnesty's 81 Pegasus names, Operation Triangulation,
    QuaDream) comes from iPhone investigations, where spyware imitated Apple's
    service names - and some are ordinary Android services: comparing them
    would report 'gatekeeperd' (Android's lock-screen service) as Pegasus on
    every Android phone. They are used on iPhones only."""
    names = len(ctx.iocs.of_type(TYPE_PROCESS))
    if names:
        r.note("android: {} process-name indicators were not compared - they come from "
               "iPhone investigations and some match normal Android services".format(names))
    seen, count, found_input = set(), 0, False
    def process_name(value, source):
        nonlocal count
        count += 1
        # Only the executable/app name is compared, never arguments, environment
        # variables or incidental app-id text elsewhere in a JSON record.
        app = value.split(":", 1)[0]
        if app in seen:
            return
        seen.add(app)
        ind = ctx.iocs.lookup_typed(TYPE_APP_ID, app)
        if ind and not ios_only(ind):
            before = len(r.hits)
            _an_hit(r, ind, "running process " + value,
                    "an app the researchers name was running")
            if len(r.hits) > before:
                r.hits[-1].artifact = source

    # ps.txt is what older AndroidQF releases wrote.
    for filename in ("processes.json", "processes.txt", "ps.txt"):
        path = os.path.join(folder, filename)
        try:
            if not _an_exists(path):
                continue
            found_input = True
            if filename.endswith(".json"):
                # AndroidQF collector's ProcessInfo output: array of records,
                # pid integer and command_line array. A null/empty command line
                # may be a kernel task; its comm filename is not an app identity.
                records = _an_load_json(path)
                if not isinstance(records, list):
                    raise ValueError("unsupported process JSON; expected an array")
                if len(records) > 200000:
                    r.could_not_run("android:processes", "process JSON row limit reached")
                invalid = unavailable = 0
                for record in records[:200000]:
                    if (not isinstance(record, dict) or type(record.get("pid")) is not int
                            or record["pid"] <= 0 or "command_line" not in record):
                        invalid += 1
                        continue
                    command = record["command_line"]
                    if command is None or command == []:
                        unavailable += 1
                        continue
                    if (not isinstance(command, list) or not command
                            or not all(isinstance(v, str) for v in command)
                            or not command[0] or len(command[0]) > 4096
                            or any(ord(c) < 32 for c in command[0])):
                        invalid += 1
                        continue
                    process_name(command[0], path)
                if invalid:
                    r.skipped += invalid
                    r.could_not_run("android:processes", "{} invalid process JSON record(s) were not searched".format(invalid))
                if unavailable:
                    r.skipped += unavailable
                    r.could_not_run("android:processes", "{} process command line(s) unavailable; kernel tasks or unreadable records cannot be classified".format(unavailable))
            else:
                lines = _an_read(path, _AN_MAX_LOG_BYTES).decode("utf-8", "strict").splitlines()
                if not lines or not set(lines[0].upper().split()).intersection({"NAME", "CMD", "COMMAND"}):
                    raise ValueError("missing process-list header")
                for line in lines[1:]:
                    parts = line.split()
                    if parts:
                        process_name(parts[-1], path)
        except (OSError, ValueError, RecursionError) as exc:
            r.could_not_run("android:processes", "{}: {}".format(filename, _an_why(exc)))
    r.submetrics["android_processes"] = count
    if count:
        _an_count_read(r, count)
        r.ran("android:processes")
    else:
        r.could_not_run("android:processes", "no supported process records" if found_input else "process list missing (processes.json, processes.txt or ps.txt)")


def _an_properties(r, ctx, props):
    if not props:
        r.could_not_run("android:properties", "no system properties in the collection")
        return
    builtin = {ind.value: ind for ind in dt_android_property_indicators()}
    for key in props:
        ind = ctx.iocs.lookup_typed(TYPE_ANDROID_PROP, key) or builtin.get(key)
        if ind:
            _an_hit(r, ind, "system property " + key,
                    "a system property the researchers tie to spyware is set")
    patch = props.get("ro.build.version.security_patch", "")
    try:
        age = (datetime.date.today() - datetime.date.fromisoformat(patch)).days
    except ValueError:
        age = None
    if age is not None and age > _AN_PATCH_DAYS:
        r.add_door(Door("android:security-updates", DOOR_OPEN,
                        "Android security updates are {} days old".format(age), _AN_WHY_PATCH,
                        "Settings > System > Software update (and Settings > Security > Google Play system update). "
                        "If no update is offered, the phone no longer gets fixes: consider replacing it.",
                        "", "high", "patch level " + sanitize_untrusted(patch)[:20]))
    elif age is not None:
        r.add_door(Door("android:security-updates", DOOR_CLOSED, "Android security updates are recent"))
    crypto = props.get("ro.crypto.state", "")
    if crypto == "unencrypted":
        r.add_door(Door("android:encryption", DOOR_OPEN, "The phone's storage is not encrypted",
                        "If the phone is taken or seized, its contents can be read without the passcode.",
                        "Set a screen lock (PIN or password); on older phones also run Settings > Security > "
                        "Encrypt phone.", "", "high"))
    elif crypto == "encrypted":
        r.add_door(Door("android:encryption", DOOR_CLOSED, "The phone's storage is encrypted"))
    _an_count_read(r, len(props))
    r.ran("android:properties")


def _an_settings(r, settings, info):
    if not settings:
        r.could_not_run("android:settings", "no settings in the collection")
        return
    services = settings.get("enabled_accessibility_services", "")
    if services and services != "null":
        r.add_lead(Lead("android:settings", "enabled_accessibility_services",
                        "apps with accessibility access: " + services.replace(":", ", "),
                        _AN_WHY_ACCESS))
    if settings.get("package_verifier_enable") == "0":
        r.add_door(Door("android:play-protect", DOOR_OPEN, "App verification (Play Protect) is switched off",
                        _AN_WHY_VERIFY, "Play Store > your profile picture > Play Protect > Settings > turn on "
                        "'Scan apps with Play Protect'.", "", "medium"))
    elif settings.get("package_verifier_enable") == "1":
        r.add_door(Door("android:play-protect", DOOR_CLOSED, "App verification (Play Protect) is on"))
    if settings.get("adb_wifi_enabled") == "1":
        r.add_door(Door("android:wireless-debugging", DOOR_OPEN, "Wireless debugging is on", _AN_WHY_WIFI_ADB,
                        "Settings > System > Developer options > turn off Wireless debugging.", "", "high"))
    if settings.get("adb_enabled") == "1":
        r.note("android: USB debugging was on - the collection needs it. Switch it off when "
               "you are done (Settings > System > Developer options), and revoke USB "
               "debugging authorisations.")
        r.add_door(Door("android:usb-debugging", DOOR_OPEN, "USB debugging is on",
                        "A computer the phone is plugged into can read it and install apps once it is trusted. "
                        "The collection needed it on; it should not stay on.",
                        "Settings > System > Developer options > Revoke USB debugging authorisations, then turn off "
                        "USB debugging.", "", "low"))
    third_party_admins = sorted(a for a in info["admins"] if a in info["third_party"])
    if third_party_admins:
        r.add_lead(Lead("android:settings", "device admins",
                        "apps that are device admins: " + ", ".join(third_party_admins),
                        _AN_WHY_ADMIN))
    _an_count_read(r, len(settings))
    r.ran("android:settings")


def _an_device_security(r, folder, props):
    """Phone-wide signs of a modified phone. 'yellow' boot state is NOT flagged:
    it is how GrapheneOS and other properly signed custom systems report."""
    read = 1 if props else 0
    if props.get("ro.debuggable") == "1" or props.get("ro.secure") == "0":
        r.add_lead(Lead("android:device-security", "ro.debuggable / ro.secure",
                        "the phone runs a debug or engineering build", _AN_WHY_BUILD))
    if props.get("ro.boot.flash.locked") == "0" or props.get(
            "ro.boot.verifiedbootstate") == "orange":
        r.add_lead(Lead("android:device-security", "ro.boot.flash.locked",
                        "the bootloader is unlocked", _AN_WHY_BOOT))
    try:
        selinux = _an_read(os.path.join(folder, "selinux.txt"), _AN_MAX_JSON_BYTES).decode(
            "utf-8", "replace").strip()
        if not selinux:
            raise ValueError("empty SELinux record")
    except (OSError, ValueError) as exc:
        selinux = ""
        r.could_not_run("android:device-security", "SELinux record: {}".format(_an_why(exc)))
    read += 1 if selinux else 0
    if selinux and selinux.lower() != "enforcing":
        r.add_lead(Lead("android:device-security", "selinux",
                        "SELinux is '{}', not enforcing".format(selinux[:40]), _AN_WHY_SELINUX))
    try:
        mounts = _an_load_json(os.path.join(folder, "mounts.json"))
    except (OSError, ValueError) as exc:
        mounts = None
        r.could_not_run("android:device-security", "mounts record: {}".format(_an_why(exc)))
    if mounts is not None and not isinstance(mounts, list):
        r.could_not_run("android:device-security", "mounts record must be a JSON list")
        mounts = None
    read += 1 if mounts else 0
    for m in mounts or []:
        text = m if isinstance(m, str) else json.dumps(m)
        if re.search(r"\s/system(\s|$)", " " + text + " ") and re.search(r"\brw\b", text):
            r.add_lead(Lead("android:device-security", "mounts",
                            "the system partition is mounted writable", _AN_WHY_MOUNT))
            break
    _an_count_read(r, read)
    if not read:
        return      # no property, SELinux or mount record was readable: nothing was checked
    r.ran("android:device-security")


def _an_files(r, ctx, folder):
    path = os.path.join(folder, "files.json")
    count = invalid = valid = hashed = some_digest = 0
    builtin = dt_android_path_indicators()
    need_sha1 = bool(ctx.iocs.of_type(TYPE_SHA1))
    try:
        for f in _an_file_records(path):
            count += 1
            if not isinstance(f, dict) or not isinstance(f.get("path"), str) or not f["path"]:
                invalid += 1
                continue
            p = str(f.get("path") or "")
            ind = ctx.iocs.lookup_typed(TYPE_FILE_PATH, p)
            if not (ind and ioc_exact_identity(ind, p)):
                # A built-in location is a folder: anything inside it counts too.
                ind = next((b for b in builtin if p == b.value or p.startswith(b.value + "/")), None)
            if ind:
                _an_hit(r, ind, p, "a file at a path the researchers tie to spyware")
            sha = str(f.get("sha256") or "").lower()
            if not _AN_SHA256_RE.fullmatch(sha):
                sha = ""
            sha1 = str(f.get("sha1") or "").lower()
            if not _AN_SHA1_RE.fullmatch(sha1):
                sha1 = ""
            # Counted as fingerprinted only if it carries every digest kind the
            # loaded indicators need: a file with a SHA-256 but no SHA-1 was not
            # compared with the SHA-1-only samples.
            if sha and (sha1 or not need_sha1):
                hashed += 1
            if sha or (sha1 and need_sha1):
                some_digest += 1
            ind = ctx.iocs.lookup_typed(TYPE_SHA256, sha) if sha else None
            if ind:
                _an_hit(r, ind, p, "this file has the fingerprint of a published sample")
            ind = ctx.iocs.lookup_typed(TYPE_SHA1, sha1) if sha1 else None
            if ind:
                _an_hit(r, ind, p, "this file has the SHA-1 fingerprint of a published sample")
            base = p.rsplit("/", 1)[-1]
            ind = ctx.iocs.lookup_typed(TYPE_FILE_NAME, base) if base else None
            if ind and ioc_exact_identity(ind, base):
                r.add_lead(Lead("android:files", p,
                                "a file name researchers list ({}); a name alone is weak".format(base),
                                "Ordinary software can use the same file name."))
    except (OSError, ValueError, RecursionError) as exc:
        r.could_not_run("android:files", "file list: {}".format(_an_why(exc)))
    valid = count - invalid
    if invalid and valid:
        r.could_not_run("android:files", "invalid file-list record(s): {}".format(invalid))
    if not valid:
        r.could_not_run("android:files", "AndroidQF could not list files on this phone")
    else:
        _an_count_read(r, valid)
        r.ran("android:files")
        # Paths and names were checked; fingerprints only where AndroidQF
        # recorded them (its "hash files" option), so say how many.
        if hashed == valid:
            r.ran("android:file-hashes")
        elif not some_digest:
            r.could_not_run("android:file-hashes", "the collection has no file fingerprints (AndroidQF's "
                            "\"hash files\" option was off), so files were checked by path and name only")
        else:
            r.could_not_run("android:file-hashes", (
                "{} of {} listed file(s) lack a valid SHA-256 or SHA-1 fingerprint, so they were "
                "not compared with every published sample fingerprint" if need_sha1 else
                "{} of {} listed file(s) have no valid fingerprint, so "
                "they were checked by path and name only").format(valid - hashed, valid))
    r.submetrics["android_files_listed"] = valid
    r.submetrics["android_files_hashed"] = hashed



def _an_root(r, folder):
    try:
        found = _an_load_json(os.path.join(folder, "root_binaries.json"))
    except (OSError, ValueError) as exc:
        r.could_not_run("android:root", "root-tool record: {}".format(_an_why(exc)))
        return
    if not isinstance(found, list):
        r.could_not_run("android:root", "root-tool record must be a JSON list")
        return
    if found:
        r.add_lead(Lead("android:root", "root_binaries.json",
                        "root tools found: " + ", ".join(str(x) for x in found)[:300],
                        _AN_WHY_ROOT))
    r.ran("android:root")


def _an_history(r, ctx, sections):
    battery = sections.get("batterystats")
    if battery is None:
        r.could_not_run("android:history", "no battery history in the collection")
        return
    if not battery.strip():
        r.could_not_run("android:history", "the battery history in the collection is empty")
        return
    changes = _an_battery_changes(battery)
    _an_count_read(r, len(changes))
    reported = set()
    for verb, app, period in changes:
        ind = ctx.iocs.lookup_typed(TYPE_APP_ID, app)
        if ind and (app, verb) not in reported:
            reported.add((app, verb))
            word = {"Install": "installed", "Update": "updated",
                    "Uninstall": "REMOVED"}[verb]
            _an_hit(r, ind, "battery history (package changes)",
                    "an app the researchers name was {} on this phone (day ending {})".format(
                        word, period[:10] or "unknown"),
                    evidence=EV_DEVICE_LOG, observed=period)
    r.submetrics["android_package_changes"] = len(changes)
    r.ran("android:history")


def _an_log_place(name, low, value):
    """"phone log <file>, line <n>" for the first mention of `value` in the
    lower-cased log bytes, so a reviewer can find it; just the file when the
    text is not found (a boundary rule matched something this simple search
    does not)."""
    pos = low.find(value.lower().encode("utf-8", "replace")) if value else -1
    if pos < 0:
        return "phone log " + name
    return "phone log {}, line {}".format(name, low.count(b"\n", 0, pos) + 1)


def _an_device_logs(r, ctx, folder, already):
    read = 0
    app_set, originals = _an_app_id_set(ctx)
    # logcat_old.txt is the log from before the phone last restarted (AndroidQF runs "logcat -L"). Older AndroidQF
    # releases and some phones have none, so only a file that is there is read; its absence is not a gap.
    for name in ("dumpsys.txt", "logcat.txt", "logcat_old.txt"):
        path = os.path.join(folder, name)
        if name == "logcat_old.txt" and not os.path.lexists(path):
            continue
        try:
            with _an_open(path, "rb") as fh:
                data = fh.read(_AN_MAX_LOG_BYTES + 1)
        except OSError as exc:
            r.could_not_run("android:device-logs", "{}: {}".format(name, _an_why(exc)))
            continue
        if len(data) > _AN_MAX_LOG_BYTES:
            r.could_not_run("android:device-logs", "{} exceeds the read limit; its remaining "
                           "bytes were not checked".format(name))
            data = data[:_AN_MAX_LOG_BYTES]
        sample = data[:65536]
        if sample.count(b"\x00") > len(sample) // 20:
            # Binary, not a text log: AndroidQF writes text. Nothing was read from it.
            r.could_not_run("android:device-logs", "{} is not a text log and was not searched".format(name))
            continue
        read += len(data)
        if name == "dumpsys.txt":
            # Same number of lines as before, so a line number still points into
            # the collection's file.
            for region in _AN_CONFIG_REGIONS:
                data = region.sub(lambda m: b"\n" * m.group(0).count(b"\n"), data)
        low = data.lower()
        for ind in ctx.iocs.search_bytes(low):
            _an_hit(r, ind, _an_log_place(name, low, ind.value),
                    "the phone's own system log names it", evidence=EV_DEVICE_LOG)
        if app_set is not None:
            app_low = low
            if name == "dumpsys.txt":
                # Line count kept, so a line number still points into the file.
                app_low = _AN_VENDOR_APP_LISTS.sub(
                    lambda m: b"\n" * m.group(0).count(b"\n"),
                    _AN_DECLARATION_LINES.sub(b"", data)).lower()
            for shadow in app_set.search_bytes(app_low):
                if shadow.value in already:
                    continue
                already.add(shadow.value)
                _an_hit(r, originals[shadow.value], _an_log_place(name, app_low, shadow.value),
                        "the phone's system records name this app (it may have been "
                        "installed earlier)", evidence=EV_DEVICE_LOG)
        text = data.decode("utf-8", "replace")
        usb = dt_android_usb(text)
        for vid, pid in sorted({(v, p) for v, p, _n in usb}):
            lines = [n for v, p, n in usb if (v, p) == (vid, pid)]
            _an_hit(r, dt_usb_indicator(vid, pid), "phone log " + name + ", line {}".format(lines[0]),
                    "the phone recorded {} with device version 12.34 ({} time{}, first at line {}). "
                    "Cellebrite's unlocking hardware imitates exactly this device to break into "
                    "locked phones; a real device does not report that version.".format(
                        DT_CELLEBRITE_USB[(vid, pid)], len(lines), "" if len(lines) == 1 else "s",
                        lines[0]), evidence=EV_DEVICE_LOG)
        r.submetrics["android_forensic_usb_records"] = r.submetrics.get(
            "android_forensic_usb_records", 0) + len(usb)
        for ind in list(ctx.iocs.of_type(TYPE_FILE_PATH)) + dt_android_path_indicators():
            if ind.value not in already and ioc_path_mentioned(ind, text):
                already.add(ind.value)
                _an_hit(r, ind, _an_log_place(name, low, ind.value),
                        "the phone's system records name this spyware path",
                        evidence=EV_DEVICE_LOG)
    if not read:
        r.could_not_run("android:device-logs", "no dumpsys or logcat output in the collection")
        return
    r.submetrics["android_log_bytes"] = read
    _an_count_read(r, 1)
    r.ran("android:device-logs")


def _an_crashes(r, ctx, folder):
    tombs = _an_tombstones(folder)
    if tombs is None:
        r.could_not_run("android:crashes", "bug report missing or unreadable; crash records "
                       "were not checked")
        return
    unreadable = 0
    for name, when, cmdline in tombs:
        if not cmdline:
            unreadable += 1
            continue
        app = cmdline.split(":", 1)[0].strip()
        ind = ctx.iocs.lookup_typed(TYPE_APP_ID, app)
        if ind is None:
            executable = cmdline.split(" ", 1)[0]
            candidate = ctx.iocs.lookup_typed(TYPE_FILE_PATH, executable)
            if candidate and ioc_exact_identity(candidate, executable):
                ind = candidate
        if ind:
            _an_hit(r, ind, "crash record " + name.rsplit("/", 1)[-1],
                    "a crash record names it: " + cmdline[:200], evidence=EV_DEVICE_LOG,
                    observed=when)
            continue
        # The process's arguments can name a server (a --c2 option, a URL it was started with). That is a mention
        # in the command line, not proof of contact, so it is graded as a reference - worth a look.
        args = cmdline.split(" ", 1)[1] if " " in cmdline else ""
        for found in ctx.iocs.search(args.lower()) if args else ():
            if found.type in (TYPE_DOMAIN, TYPE_IP):
                _an_hit(r, found, "crash record " + name.rsplit("/", 1)[-1],
                        "a crashed process was started with it in its command line: " + cmdline[:200],
                        evidence=EV_REFERENCED, observed=when)
    r.submetrics["android_crash_records"] = len(tombs)
    _an_count_read(r, len(tombs) - unreadable)
    if unreadable:
        r.could_not_run("android:crashes", "{} of {} crash record(s) in the bug report had no "
                        "readable command line, so they were not compared".format(unreadable, len(tombs)))
    if tombs and unreadable == len(tombs):
        return      # nothing in any crash record could be read: not a clean read
    r.ran("android:crashes")


def _an_messages(r, ctx, folder):
    path = os.path.join(folder, "backup.ab")
    if not _an_exists(path):
        r.could_not_run("android:messages", "no SMS backup in the collection, so links in "
                        "messages were not checked")
        return
    messages, problem = _an_sms_from_backup(path, ctx.backup_password)
    if problem:
        r.could_not_run("android:messages", problem)
    for msg in messages:
        body = str(msg.get("body") or "")
        if not body:
            continue
        when = ""
        try:
            stamp = int(msg.get("date"))
            # SMS dates are milliseconds; MMS dates are seconds.
            when = datetime.datetime.fromtimestamp(stamp if stamp < 10 ** 11 else stamp / 1000).isoformat(
                timespec="seconds")
        except (TypeError, ValueError, OSError, OverflowError):
            pass
        kind = "MMS" if msg.get("_mms") else "SMS"
        address = msg.get("address")
        if not address and msg.get("_mms"):
            found = re.search(r"'address': '([^']{1,40})'", str(msg.get("mms_addresses") or ""))
            address = found.group(1) if found else ""
        # Folder 1 is the inbox. Sent, draft, outbox and failed messages were
        # written on this phone, so a link in them is a reference, not delivery.
        received = str(msg.get("type")) == "1"
        for ind in ctx.iocs.search(body.lower()):
            _an_hit(r, ind, "{} {} {}".format(kind, "from" if received else "to/with",
                                              str(address or "unknown")[:40]),
                    "a text message contains it: " + body[:200],
                    evidence=EV_RECEIVED if received else EV_REFERENCED, observed=when)
    r.checked += len(messages)
    r.submetrics["android_sms_messages"] = len(messages)
    _an_count_read(r, len(messages))
    if not problem or messages:
        r.ran("android:messages")


def run(ctx) -> ModuleResult:
    supplied = getattr(ctx, "phone_path", "") or ""
    if supplied and not path_problem(os.path.abspath(supplied)) and os.path.isfile(supplied) \
            and br_is_bugreport(supplied):
        return _an_run_bugreport(ctx, os.path.abspath(supplied))
    if supplied and not path_problem(os.path.abspath(supplied)) and os.path.isfile(supplied):
        # A file that is not a bug report (or a damaged one): say so, rather than treating it as a folder.
        r = ModuleResult(NAME)
        ctx.partial = r
        r.could_not_run("android", "this file is not an Android bug report that can be read - if it is one, it may "
                                   "be damaged or unfinished: make a new one. An AndroidQF collection must be "
                                   "unzipped first and its folder chosen")
        return r
    return _an_run_folder(ctx, supplied)


def _an_run_bugreport(ctx, path) -> ModuleResult:
    """A bug report made on the phone: its parts are written, in AndroidQF's shapes, to a private temporary
    folder that the usual checks read; what a bug report cannot hold is reported as not checked."""
    import shutil
    import tempfile
    from ..localpaths import local_temp_dir
    work = tempfile.mkdtemp(prefix="zb-bugreport-", dir=local_temp_dir())
    try:
        try:
            found = br_to_collection(path, work)
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError, MemoryError) as exc:
            r = ModuleResult(NAME)
            ctx.partial = r
            r.could_not_run("android", "the bug report could not be read ({})".format(_an_why(exc)))
            return r
        try:
            r = _an_run_folder(ctx, work)
        except MemoryError:
            # A huge or crafted bug report: a gap, never a crash that loses the rest of the scan.
            r = ModuleResult(NAME)
            ctx.partial = r
            r.could_not_run("android", "the bug report is too large to check on this computer (out of memory)")
            return r
        r.note("android: read from an Android bug report made on the phone{} - it holds the phone's system "
               "state, settings and logs, but not the apps' files, the file list or text messages.".format(
                   " on " + found["made"][:16].replace("T", " ") if found["made"] else ""))
        if not found["apps"]:
            r.could_not_run("android:packages", "the bug report has no app list (dumpsys package)")
        if found.get("too_big_to_copy"):
            r.could_not_run("android:crashes", "the bug report is larger than 1 GB, so its crash records were not "
                                               "read")
        if found.get("cut"):
            # The checks above ran on what was read; say plainly that the rest of the report was not.
            r.could_not_run("android:bug-report-size", "the bug report is larger than {} MB: only its first {} MB "
                            "were read, so apps, settings and log records after that point were not checked".format(
                                BR_MAX_TEXT // 2 ** 20, BR_MAX_TEXT // 2 ** 20))
        # What a bug report cannot hold: one gap per check, in bug-report words (the folder reader words them for
        # an AndroidQF collection - "not in the collection", "AndroidQF could not list files").
        kept, seen = [], set()
        for check in r.checks:
            if not check.ran and check.name in BR_NOT_IN_A_BUG_REPORT:
                if check.name in seen:
                    continue
                seen.add(check.name)
                check.reason = BR_NOT_IN_A_BUG_REPORT[check.name]
            kept.append(check)
        r.checks[:] = kept
        r.notes[:] = [_an_bugreport_note(n) for n in r.notes
                      if not any(n.startswith(name + ": could not run (") for name in seen)]
        r.notes.extend("{}: could not run ({})".format(name, BR_NOT_IN_A_BUG_REPORT[name]) for name in sorted(seen))
        for door in getattr(r, "doors", []):
            if getattr(door, "door", "") == "android:usb-debugging":
                door.why = ("A computer the phone is plugged into can read it and install apps once it is "
                               "trusted. A bug report does not need it; it should not stay on.")
        prefix = work.rstrip("\\/") + os.sep
        for hit in r.hits:
            if hit.artifact and str(hit.artifact).startswith(prefix):
                hit.artifact = "{} ({})".format(path, str(hit.artifact)[len(prefix):])
        return r
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _an_bugreport_note(note):
    """A note the collection reader wrote, reworded where it would be wrong for a bug report."""
    if note.startswith("android: USB debugging was on - the collection needs it."):
        return ("android: USB debugging is on. A bug report does not need it: switch it off (Settings > System > "
                "Developer options), and revoke USB debugging authorisations.")
    if note.startswith("android: collection made "):
        return note.replace("android: collection made ", "android: bug report made ", 1)
    return note


def _an_run_folder(ctx, folder) -> ModuleResult:
    r = ModuleResult(NAME)
    ctx.partial = r
    folder = folder or ""
    problem = path_problem(os.path.abspath(folder)) if folder else "no folder given"
    if problem or not _an_exists(os.path.join(folder, "packages.json")):
        r.could_not_run("android", "not an AndroidQF collection folder ({})".format(
            problem or "packages.json missing"))
        return r
    try:
        acquisition = _an_load_json(os.path.join(folder, "acquisition.json"))
        started = acquisition.get("started", "") if isinstance(acquisition, dict) else ""
    except (OSError, ValueError, RecursionError):
        started = ""
    r.submetrics["collected"] = 1
    try:
        _an_integrity(r, folder)
    except Exception as exc:  # noqa: BLE001 - a crafted list costs only this check, never the collection
        r.could_not_run("android:collection-integrity", "the fingerprint comparison stopped: {}".format(
            _an_why(exc)))
    if started:
        r.note("android: collection made {}".format(str(started)[:19]))

    try:
        dumpsys_text = _an_read(os.path.join(folder, "dumpsys.txt"), _AN_MAX_LOG_BYTES).decode("utf-8", "replace")
        sections = _an_sections(dumpsys_text)
        _an_dump_timeouts(r, dumpsys_text)
    except (OSError, ValueError) as exc:
        sections = {}
        r.could_not_run("android:history", "dumpsys metadata: {}".format(_an_why(exc)))
    settings = {}
    for name in ("settings_global.txt", "settings_secure.txt", "settings_system.txt"):
        try:
            settings.update(_an_kv(os.path.join(folder, name), strict=True))
        except (OSError, ValueError) as exc:
            r.could_not_run("android:settings", "{}: {}".format(name, _an_why(exc)))
    try:
        third_party = {str(p.get("name")) for p in _an_load_json(
            os.path.join(folder, "packages.json"))
            if isinstance(p, dict) and p.get("third_party")}
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        third_party = set()
    access = re.findall(r"\{?([\w.]+)/", settings.get("enabled_accessibility_services", ""))
    # Every user's "Enabled services:" line: a second user or a work profile has its own block, and a service
    # switched on there has the same power over what happens in that profile.
    for enabled in re.findall(r"Enabled services:([^\n]*)", sections.get("accessibility", "")):
        access += re.findall(r"\{([\w.]+)/", enabled)
    info = {
        "installed": _an_install_times(sections.get("package", "")),
        "receivers": _an_receivers(sections.get("package", "")),
        "appops": {k: v for k, v in _an_appops(sections.get("appops", "")).items()
                   if k not in _AN_FOOTPRINT_APPS},
        "admins": _an_device_admins(sections.get("device_policy", "")),
        "notification": set(re.findall(r"([\w.]+)/",
                                       settings.get("enabled_notification_listeners", ""))),
        "accessibility": set(access),
        "third_party": third_party,
        "owners": _an_owners(sections.get("device_policy", "")),
        "battery": _an_battery_exempt(sections.get("deviceidle", "")),
        "vpn": str(settings.get("always_on_vpn_app", "") or "").strip()
        if str(settings.get("always_on_vpn_app", "")).strip() not in ("", "null") else "",
        "started": started,
    }
    props = _an_getprop(os.path.join(folder, "getprop.txt"))

    # Each part is guarded on its own: a collection made by hand, cut short or
    # damaged costs only the part it damaged, reported as a gap - never the
    # whole report.
    def guarded(check, fn, *args):
        before = len(r.hits)
        try:
            fn(*args)
        except Exception as exc:  # malformed collection data of any shape
            r.could_not_run(check, "this part of the collection could not be read "
                            "({}: {})".format(type(exc).__name__, str(exc)[:200]))
        finally:
            source = {"android:packages": "packages.json", "android:processes": "processes.txt",
                      "android:properties": "getprop.txt", "android:files": "files.json",
                      "android:history": "dumpsys.txt", "android:messages": "backup.ab",
                      "android:crashes": "bugreport",
                      "android:browser-history": "browser_history"}.get(check, check)
            for hit in r.hits[before:]:
                if check == "android:device-logs" and hit.location.startswith("phone log "):
                    source = hit.location[len("phone log "):].split(",", 1)[0]
                hit.artifact = os.path.join(folder, source)

    guarded("android:packages", _an_packages, r, ctx, folder, info)
    guarded("android:packages", _an_package_users, r, folder)
    guarded("android:processes", _an_processes, r, ctx, folder)
    guarded("android:properties", _an_properties, r, ctx, props)
    guarded("android:settings", _an_settings, r, settings, info)
    guarded("android:device-security", _an_device_security, r, folder, props)
    guarded("android:files", _an_files, r, ctx, folder)
    guarded("android:root", _an_root, r, folder)
    guarded("android:root", _an_magisk, r, folder)
    guarded("android:root", _an_init_scripts, r, ctx, folder)
    guarded("android:browser-history", _an_browser_history, r, ctx, folder)
    guarded("android:history", _an_history, r, ctx, sections)
    already = {h.indicator for h in r.hits}
    guarded("android:device-logs", _an_device_logs, r, ctx, folder, already)
    guarded("android:crashes", _an_crashes, r, ctx, folder)
    guarded("android:messages", _an_messages, r, ctx, folder)
    return r
