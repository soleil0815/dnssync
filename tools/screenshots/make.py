#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Erzeugt die Bilder für die Anleitungen aus der echten Oberfläche.

Alle Geräte, Adressen und Namen sind erfunden. Benötigt: pip install playwright
Aufruf: python3 tools/screenshots/make.py
"""
import json
import pathlib
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "images"
PANEL = (ROOT / "package/ui/src/panel.js").read_text()
W, H = 1000, 640

ZONE, REV = "example.lan", "2.168.192.in-addr.arpa"


def rec(op, host, typ, ip, foreign=False, value=None):
    node = host if typ == "A" else ip.rsplit(".", 1)[1]
    val = ip if typ == "A" else (value or f"{host}.{ZONE}")
    return {"op": op, "zone": ZONE if typ == "A" else REV, "node": node, "type": typ, "value": val, "foreign": foreign}


def row(n, host, os, source, status, reason="", actions=(), detail=""):
    ip = f"192.168.2.{n}"
    return {"ip": ip, "mac": f"02:00:5e:00:00:{n % 256:02x}", "host": host, "source": source, "os": os, "model": "",
            "status": status, "reason": reason, "detail": detail, "plan": f"{n:024x}" if actions else "", "actions": list(actions)}


ROWS = [
    row(21, "imac-empfang", "macOS", "bonjour", "ok"),
    row(34, "macbook-anna", "macOS", "bonjour", "change", actions=[
        rec("add", "macbook-anna", "A", "192.168.2.34"), rec("add", "macbook-anna", "PTR", "192.168.2.34")]),
    row(47, "macbook-jonas", "macOS", "bonjour", "conflict", "foreign", [
        rec("add", "macbook-jonas", "A", "192.168.2.47"), rec("add", "macbook-jonas", "PTR", "192.168.2.47"),
        rec("del", "macbook-jonas", "A", "192.168.2.19", True)]),
    row(52, "macmini-studio", "macOS", "dhcp", "conflict", "foreign", [
        rec("add", "macmini-studio", "A", "192.168.2.52"), rec("add", "macmini-studio", "PTR", "192.168.2.52"),
        rec("del", "", "PTR", "192.168.2.52", True, "alter-pc." + ZONE)]),
    row(60, "pc-buero", "Windows 11 Pro", "dhcp", "skip", "windows"),
    row(71, "drucker", "", "dhcp", "skip", "notdomain"),
]
CHECKS = [("tool", "/usr/bin/samba-tool"), ("conf", "/var/packages/DirectoryServerForWindowsDomain/conf/etc/synoadserver.conf"),
          ("leases", "6 – /etc/dhcpd/dhcpd.conf.leases"), ("dns", ZONE), ("reverse", REV), ("ad", "9"),
          ("protect", "127.0.0.1, 192.168.2.10"), ("server", "192.168.2.10"), ("bonjour", "3")]
NOW = 1798185600  # 25.12.2026, 08:00 UTC

PAGE = """<!doctype html><meta charset="utf-8"><style>
body{margin:0;background:#fff}#w{position:absolute;inset:10px;border:1px solid #c4ccd6;border-radius:8px;overflow:hidden}
#h{height:36px;font:600 13px/36px sans-serif;text-align:center;background:#f3f5f8;border-bottom:1px solid #dde3ea;color:#1f2a37}
#b{position:absolute;top:37px;left:0;right:0;bottom:0}</style><div id="w"><div id="h">DNS Sync</div><div id="b"></div></div>"""


def status(audit):
    rows = json.loads(json.dumps(ROWS))
    if not audit:
        rows[1].update(status="done")
    return {"success": True, "version": "0.9.0", "config": {"audit": audit, "ptr": True, "map": {}},
            "last": {"rev": 1, "time": NOW, "audit": audit, "zone": ZONE, "reverse": [REV], "aborted": False, "rows": rows, "events": [],
                     "checks": [{"id": i, "state": "ok", "detail": d} for i, d in CHECKS]},
            "events": [], "approved": [], "busy": False, "online": True, "everSeen": True, "workerOld": False}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for lang, code in (("ger", "de"), ("enu", "en")):
            ctx = browser.new_context(viewport={"width": W, "height": H}, device_scale_factor=1.5, timezone_id="Europe/Berlin")
            t = {"de": ("Selbsttest", "Ausgewählte freigeben"),
                 "en": ("Self-test", "Approve selected")}[code]

            def show(audit):
                page = ctx.new_page()
                page.set_content(PAGE)
                page.add_script_tag(content=PANEL)
                page.evaluate("""([s, lang]) => { new DNSSyncPanel({container: document.getElementById('b'), lang,
                    origin: 'https://nas.example.lan:5001', sourcePath: '/webman/3rdparty/DNSSync/api.cgi?a=source',
                    api: () => Promise.resolve(s)}); }""", [status(audit), lang])
                page.wait_for_selector("table")
                return page

            def shot(page, name):
                page.wait_for_timeout(200)
                page.screenshot(path=OUT / f"{name}.{code}.png")

            page = show(True)
            shot(page, "audit")
            page.click(f"text={t[0]}")
            shot(page, "selftest")
            page = show(False)
            page.check("[data-pick=all]")
            page.click(f"button:has-text('{t[1]}')")
            shot(page, "approve")
            ctx.close()
        browser.close()


if __name__ == "__main__":
    main()
