"""The page never waits forever for a checker that does not start.

    python web/phone/tests/stall_checks.py [DIST] [--chrome PATH]

Makes copies of the built page (default web/phone/dist) whose worker is replaced
by one that stays silent, one that reports its first step and then stops, one
that becomes ready only after the step limit, and one that fails while
starting. The page's time limits are shortened in the copies. Each copy must end
with the plain "update your browser" message (or, for the late one, recover and
show the seal), and the unmodified page must still start normally.
"""
import argparse
import functools
import http.server
import os
import shutil
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import serve  # noqa: E402

DIST = os.path.join(os.path.dirname(HERE), "dist")
LIMITS = "var START_SECONDS = 30, STEP_SECONDS = 120;"
SHORT = "var START_SECONDS = 3, STEP_SECONDS = 4;"
READY = ("self.postMessage({ type: 'ready', sealed: true, info: { version: '0-fixture', indicators: 1, "
         "kev: '', languages: [['en', 'English']] } })")
WORKERS = {
    "silent": "self.onmessage = () => {};\n",
    "stalls": "self.onmessage = () => { self.postMessage({ type: 'status', text: 'Starting the checking engine' }); };\n",
    "late": ("self.onmessage = () => {\n"
             "  self.postMessage({ type: 'status', text: 'Starting the checking engine' });\n"
             "  setTimeout(() => " + READY + ", 8000);\n};\n"),
    "fails": "self.onmessage = () => { self.postMessage({ type: 'error', text: 'fixture failure' }); };\n",
}
UPDATE = "update your browser"


def variant(dist, root, name):
    dest = os.path.join(root, name)
    shutil.copytree(dist, dest)
    if name in WORKERS:
        with open(os.path.join(dest, "worker.js"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(WORKERS[name])
        path = os.path.join(dest, "phone.js")
        text = open(path, encoding="utf-8").read()
        assert text.count(LIMITS) == 1, "time limits not found in phone.js"
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(LIMITS, SHORT))
    return dest


def state(page):
    return page.evaluate("""() => ({
        seal: document.getElementById('seal').getAttribute('data-state'),
        loader: !document.getElementById('loader').hidden,
        error: document.getElementById('error').hidden ? '' : document.getElementById('error-text').textContent,
    })""")


def watch(browser, folder, seconds):
    handler = functools.partial(serve.Handler, directory=folder, log=None, csp=True)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    page = browser.new_page()
    try:
        page.goto("http://127.0.0.1:{}/index.html".format(srv.server_address[1]))
        seen, end = [], time.time() + seconds
        while time.time() < end:
            now = state(page)
            if not seen or seen[-1] != now:
                seen.append(now)
            time.sleep(0.25)
        return seen
    finally:
        page.close()
        srv.shutdown()


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("dist", nargs="?", default=DIST)
    p.add_argument("--chrome", help="a Chromium to use instead of Playwright's own")
    args = p.parse_args()
    from playwright.sync_api import sync_playwright
    failures = []
    with tempfile.TemporaryDirectory(prefix="zbt-phone-stall-") as root, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chrome) if args.chrome else pw.chromium.launch()
        print("browser", browser.version)
        for name, seconds in (("normal", 60), ("silent", 8), ("stalls", 9), ("late", 14), ("fails", 5)):
            seen = watch(browser, variant(args.dist, root, name), seconds)
            last = seen[-1]
            if name == "normal":
                ok = last["seal"] in ("sealed", "open") and not last["error"]
            elif name == "late":
                ok = (any(UPDATE in s["error"] or "did not start" in s["error"] for s in seen)
                      and last["seal"] == "sealed" and not last["error"])
            else:
                ok = (UPDATE in last["error"] or "did not start" in last["error"]) and not last["loader"]
            print("{:7} {}  {}".format(name, "ok  " if ok else "FAIL", last))
            if not ok:
                failures.append(name)
        browser.close()
    print("all passed" if not failures else "FAILED: " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
