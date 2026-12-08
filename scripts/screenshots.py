#!/usr/bin/env python3
# Captures README screenshots (desktop light/dark, tablet, mobile) from a running demo server and fails on
# console errors or horizontal overflow. Usage: scripts/screenshots.py [BASE_URL] [OUT_DIR]   (needs Python Playwright)
import sys, json
from playwright.sync_api import sync_playwright
base=sys.argv[1] if len(sys.argv)>1 else "http://127.0.0.1:8080"
out=sys.argv[2] if len(sys.argv)>2 else "docs/screenshots"
pages=["/","/repositories","/findings","/inventory","/timeline","/migration","/risk-matrix","/policies","/reports","/settings"]
errors=[]
with sync_playwright() as p:
    b=p.chromium.launch()
    repo=json.loads(b.new_page().goto(base+"/api/v1/repositories").text())["items"][0]["id"]
    for w,h,tag in [(1440,900,"desktop"),(768,1024,"tablet"),(390,844,"mobile")]:
        for scheme in (["light","dark"] if tag=="desktop" else ["light"]):
            ctx=b.new_context(viewport={"width":w,"height":h},color_scheme=scheme,locale="en-US",timezone_id="UTC")
            ctx.add_init_script(f"localStorage.setItem('ciphersight.theme', '{scheme}')")  # the UI keeps its own theme choice
            pg=ctx.new_page()
            pg.on("console", lambda m: errors.append(f"{m.type}: {m.text}") if m.type in("error",) else None)
            pg.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
            for path in pages:
                url=base+path+("?repo="+repo if path in("/timeline","/migration") else "")
                pg.goto(url); pg.wait_for_load_state("networkidle"); pg.wait_for_timeout(400)
                ow=pg.evaluate("document.documentElement.scrollWidth > window.innerWidth+1")
                if ow: errors.append(f"OVERFLOW {tag} {path} scrollWidth={pg.evaluate('document.documentElement.scrollWidth')}")
                name=(path.strip('/') or 'overview')
                if tag=="desktop" or path in("/","/findings"):
                    pg.screenshot(path=f"{out}/{tag}-{scheme}-{name}.png", full_page=True)
            ctx.close()
    # drawer
    ctx=b.new_context(viewport={"width":1440,"height":900},locale="en-US",timezone_id="UTC"); pg=ctx.new_page()
    pg.goto(base+"/findings?severity=high,critical"); pg.wait_for_load_state("networkidle")
    pg.locator("tbody tr").first.click(); pg.wait_for_timeout(700)
    pg.screenshot(path=f"{out}/desktop-light-finding-drawer.png")
    b.close()
print("\n".join(errors) or "no console errors / overflow")
sys.exit(1 if errors else 0)
