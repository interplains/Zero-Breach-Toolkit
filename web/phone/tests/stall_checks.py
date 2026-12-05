"""The page waits for a slow checker, says when it is slow, and never waits silently.

    python web/phone/tests/stall_checks.py [DIST] [--chrome PATH]

Makes copies of the built page (default web/phone/dist) whose worker is replaced
by one that stays silent, one that reports its first step and then stops, one
that reports a second step after the step limit and then becomes ready, one that
becomes ready only after the step limit, one that fails while starting, one that
crashes while starting and one that crashes after it was ready. The page's time
limits are shortened in the copies.

A silent or stalled checker keeps the loader and adds the "taking longer than
usual" note, never a hard error. A later step hides the note again, and a late
"ready" carries on normally. A failure or crash while starting ends with the
plain "update your browser" message. A crash after "ready" says the check
stopped and suggests trying again, without blaming the browser. The unmodified
page must still start normally.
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
LIMITS = "var START_SECONDS = 30, STEP_SECONDS = 300;"
SHORT = "var START_SECONDS = 3, STEP_SECONDS = 4;"
READY = ("self.postMessage({ type: 'ready', sealed: true, info: { version: '0-fixture', indicators: 1, "
         "kev: '', languages: [['en', 'English']] } })")
STATUS = "self.postMessage({ type: 'status', text: 'Starting the checking engine' })"
WORKERS = {
    "silent": "self.onmessage = () => {};\n",
    "stalls": "self.onmessage = () => { " + STATUS + "; };\n",
    "resumes": ("self.onmessage = () => {\n"
                "  " + STATUS + ";\n"
                "  setTimeout(() => self.postMessage({ type: 'status', text: 'Loading the indicator lists' }), 6000);\n"
                "  setTimeout(() => " + READY + ", 9000);\n};\n"),
    "late": ("self.onmessage = () => {\n"
             "  " + STATUS + ";\n"
             "  setTimeout(() => " + READY + ", 8000);\n};\n"),
    "fails": "self.onmessage = () => { self.postMessage({ type: 'error', text: 'fixture failure' }); };\n",
    "throws": "self.onmessage = () => { throw new Error('fixture start crash'); };\n",
    "crashes": ("self.onmessage = () => {\n"
                "  " + READY + ";\n"
                "  setTimeout(() => { throw new Error('fixture crash'); }, 1500);\n};\n"),
}
UPDATE = "update your browser"
SLOW = "taking longer than usual"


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
    return page.evaluate("""() => {
        const slow = document.getElementById('loader-slow');
        return {
            seal: document.getElementById('seal').getAttribute('data-state'),
            loader: !document.getElementById('loader').hidden,
            slow: !!slow && !slow.hidden && !document.getElementById('loader').hidden,
            slow_text: slow ? slow.textContent : '',
            error: document.getElementById('error').hidden ? '' : document.getElementById('error-text').textContent,
        };
    }""")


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


def judge(name, seen):
    last = seen[-1]
    never_failed = not any(s["error"] for s in seen)
    if name == "normal":
        return last["seal"] in ("sealed", "open") and not last["error"] and not any(s["slow"] for s in seen)
    if name in ("silent", "stalls"):
        return (never_failed and last["loader"] and last["slow"] and SLOW in last["slow_text"]
                and last["seal"] == "pending")
    if name == "resumes":
        first_slow = next((i for i, s in enumerate(seen) if s["slow"]), None)
        if first_slow is None:
            return False
        hidden_again = any(s["loader"] and not s["slow"] for s in seen[first_slow:])
        return (never_failed and hidden_again and last["seal"] == "sealed"
                and not last["loader"] and not last["slow"])
    if name == "late":
        return (never_failed and any(s["slow"] for s in seen) and last["seal"] == "sealed"
                and not last["loader"] and not last["slow"])
    if name in ("fails", "throws"):
        return UPDATE in last["error"] and not last["loader"] and not last["slow"]
    if name == "crashes":
        text = last["error"]
        return (last["seal"] == "sealed" and "stopped" in text and "try" in text.lower()
                and UPDATE not in text and "out of date" not in text)
    raise ValueError(name)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("dist", nargs="?", default=DIST)
    p.add_argument("--chrome", help="a Chromium to use instead of Playwright's own")
    args = p.parse_args()
    from playwright.sync_api import sync_playwright
    failures = []
    runs = (("normal", 60), ("silent", 8), ("stalls", 9), ("resumes", 12), ("late", 11),
            ("fails", 5), ("throws", 5), ("crashes", 6))
    with tempfile.TemporaryDirectory(prefix="zbt-phone-stall-") as root, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chrome) if args.chrome else pw.chromium.launch()
        print("browser", browser.version)
        for name, seconds in runs:
            seen = watch(browser, variant(args.dist, root, name), seconds)
            ok = judge(name, seen)
            print("{:7} {}  {}".format(name, "ok  " if ok else "FAIL",
                                       {k: v for k, v in seen[-1].items() if k != "slow_text"}))
            if not ok:
                failures.append(name)
        browser.close()
    print("all passed" if not failures else "FAILED: " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
