"""Independent scripted browser workflow against a real private loopback server.

Synthetic records only. No internet, proprietary data, or user workspace files.
Run directly: python tests/browser_acceptance.py
Optional: PX_SCREENSHOTS=/path/to/local/folder
"""
from contextlib import contextmanager
from pathlib import Path
from threading import Thread
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
import hashlib
import json
import os
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app import server
from core import Workspace
from playwright.sync_api import sync_playwright, expect


def digest(value):
    return hashlib.sha256(value).hexdigest()


@contextmanager
def local_session(db):
    httpd, url = server(Workspace(db), 0)
    thread = Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield url
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def page_in(browser, url, viewport):
    context = browser.new_context(viewport=viewport, accept_downloads=True, device_scale_factor=1)
    local = urlsplit(url)
    external, errors, failed = [], [], []
    def allow_only_local(route):
        dest = urlsplit(route.request.url)
        if dest.scheme in ("data", "blob") or (dest.scheme == "http" and dest.hostname == "127.0.0.1" and dest.port == local.port):
            route.continue_()
        else:
            external.append(dest.scheme + ":" + str(dest.hostname or ""))
            route.abort()
    context.route("**/*", allow_only_local)
    page = context.new_page()
    page.set_default_timeout(8000)
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" and "favicon.ico" not in msg.location.get("url","") else None)
    page.on("response", lambda response: failed.append(str(response.status) + " " + urlsplit(response.url).path) if response.status >= 400 and urlsplit(response.url).path not in ("/favicon.ico",) else None)
    page.goto(url, wait_until="domcontentloaded")
    assert page.url == f"http://127.0.0.1:{local.port}/", "session token retained in final address"
    assert "token=" not in page.url
    return context, page, errors, failed, external


def navigation(page, name):
    page.locator("nav").get_by_role("button", name=name).click()
    expect(page.locator("nav").get_by_role("button", name=name)).to_have_attribute("aria-current","page")


def overflow(page, stage, dims):
    info = page.evaluate("""() => ({viewport:document.documentElement.clientWidth, width:document.documentElement.scrollWidth,
      dialog:Array.from(document.querySelectorAll('dialog[open]')).map(d=>({client:d.clientWidth,scroll:d.scrollWidth, left:d.getBoundingClientRect().left,right:d.getBoundingClientRect().right}))})""")
    assert info["width"] <= info["viewport"] + 1, f"{stage} horizontal page overflow: {info}"
    for d in info["dialog"]:
        assert d["scroll"] <= d["client"] + 1 and d["left"]>=-1 and d["right"]<=info["viewport"]+1, f"{stage} dialog overflow: {info}"
    dims.append((stage,info["width"],info["viewport"]))


def expect_notice(page, text):
    expect(page.locator("#notice")).to_contain_text(text)


def verify_open_source(page):
    sheet=page.get_by_role("dialog")
    expect(sheet.get_by_text("Source and record SHA-256 verified against the retained bytes.")).to_be_visible()
    d = dict(zip(sheet.locator("dt").all_text_contents(),sheet.locator("dd").all_text_contents()))
    raw=sheet.locator("pre").text_content()
    assert digest(raw.encode())==d["Record SHA-256"], "UTF8 raw source does not equal displayed record digest"
    assert len(d["Artifact SHA-256"])==64
    return d["Record SHA-256"]


def one_workflow(browser, db, viewport, screenshots, profile):
    start = time.perf_counter()
    dims=[]
    case_title=f"Fictional {profile} replay"
    rationale="Reviewed exact retained test records; isolated synthetic lab only."
    retest="Fictional controlled retest reviewed; no real control or attack executed."
    with local_session(db) as url:
        ctx,page,errors,failed,external=page_in(browser,url,viewport)
        try:
            expect(page.get_by_text("No evidence yet. Import retained records or load the fictional demonstration.")).to_be_visible()
            expect(page.locator("#metrics .metric strong")).to_have_text(["0","0","0","0"])
            overflow(page,"empty overview",dims)

            # Exercise actual file picker/ingest and a second site containing same exact IP, plus a malformed record.
            navigation(page, "02 Evidence intake")
            page.get_by_label("Site identifier").fill("fictional-other")
            page.get_by_label("Source format").select_option("siem")
            manual = (json.dumps({"timestamp":"2026-01-15T09:00:00Z","kind":"signal","severity":1,
                    "summary":"Other-site fictional control","src_ip":"192.0.2.42","host":"training-01"})+"\r\ninvalid fiction\n").encode()
            page.get_by_label("Evidence file (max 8 MiB)").set_input_files({"name":"Fictional-other.jsonl","mimeType":"application/json","buffer":manual})
            page.get_by_role("button",name="Import and verify").click()
            expect_notice(page,"1 indexed; 1 rejected")
            overflow(page,"intake",dims)

            page.get_by_role("button",name="Load training case").click()
            expect_notice(page,"Fictional demo loaded. These are not live alerts.")
            expect(page.locator("#results article.row")).to_have_count(3)
            expect(page.get_by_text("Showing 1–3 of 3",exact=True)).to_be_visible()
            overflow(page,"demo search",dims)

            # Exact entity query; other-site same-IP row must be excluded.
            page.get_by_label("Filter").select_option("ip")
            page.get_by_label("Exact value").fill("192.0.2.42")
            page.get_by_role("button",name="Search",exact=True).click()
            expect(page.locator("#results article.row")).to_have_count(3)
            assert "Other-site fictional control" not in page.locator("#results").inner_text()
            expect(page.locator("#results")).to_contain_text("No match does not establish absence or safety")
            rows=page.locator("#results article.row")
            rows.filter(has_text="Fictional training: repeated failed sign-in").get_by_role("button",name="Verify source").click()
            first_sha=verify_open_source(page)
            overflow(page,"raw source dialog",dims)
            page.get_by_role("dialog").get_by_role("button",name="Close",exact=True).click()

            rows.filter(has_text="Fictional training: repeated failed sign-in").get_by_role("button",name="Create case",exact=True).click()
            page.get_by_role("dialog").get_by_label("Case title").fill(case_title)
            page.get_by_role("dialog").get_by_role("button",name="Create case",exact=True).click()
            expect_notice(page,"Case created with its verified anchor.")
            expect(page.locator("#caseDetail article.row")).to_have_count(1)
            overflow(page,"case",dims)
            page.get_by_role("button",name="Find related observations").click()
            sheet=page.get_by_role("dialog")
            expect(sheet.get_by_text("Advisory exact matches only. Nothing is attached automatically.")).to_be_visible()
            expect(sheet.locator("article.row")).to_have_count(2)
            assert "Other-site fictional control" not in sheet.inner_text()
            overflow(page,"related recommendations",dims)
            sheet.locator("article.row").filter(has_text="Fictional training: DNS observation").get_by_role("button",name="Attach to case").click()
            expect_notice(page,"Related record verified and attached by the analyst.")
            expect(page.locator("#caseDetail article.row")).to_have_count(2)
            page.get_by_role("button",name="Find related observations").click()
            expect(sheet.locator("article.row")).to_have_count(1)
            expect(sheet.locator("article.row")).to_contain_text("Fictional training: network connection")
            sheet.get_by_role("button",name="Close",exact=True).click()

            # Exercise second attachment entry-point from search, not just recommendation.
            navigation(page,"03 Investigation")
            page.locator("#results article.row").filter(has_text="Fictional training: network connection").get_by_role("button",name="Add to case").click()
            expect(sheet).to_contain_text("Only cases from the same site are shown.")
            sheet.get_by_role("button",name="Attach verified evidence").click()
            expect_notice(page,"Evidence is linked to the case.")
            expect(page.locator("#caseDetail article.row")).to_have_count(3)
            page.get_by_role("button",name="Evidence assistant").click()
            expect(sheet).to_contain_text("deterministic evidence assistant (not an LLM)")
            expect(sheet).to_contain_text("No inference that shared IPs or adjacent events prove causation.")
            expect(sheet.get_by_role("button",name="Verify cited source")).to_have_count(3)
            overflow(page,"evidence assistant",dims)
            sheet.get_by_role("button",name="Close",exact=True).click()

            page.locator("#caseDetail select").select_option("investigate")
            page.get_by_label("Evidence-based rationale").fill(rationale)
            page.get_by_role("button",name="Record disposition").click()
            expect_notice(page,"Human disposition recorded.")
            expect(page.get_by_label("Evidence-based rationale")).to_have_value(rationale)
            page.get_by_label("Task title").fill("Review fictional authentication test")
            page.get_by_label("Owner").fill("Fictional SOC")
            page.get_by_role("button",name="Assign task").click()
            expect_notice(page,"Follow-up task assigned.")
            page.get_by_label("Retest outcome and evidence").fill(retest)
            page.get_by_role("button",name="Record retest attestation").click()
            expect_notice(page,"Human retest attestation recorded.")
            expect(page.get_by_text(retest,exact=True)).to_be_visible()
            overflow(page,"completed workflow",dims)

            with page.expect_download() as download:
                page.get_by_role("button",name="Export JSON report").click()
            expect_notice(page,"Report exported with evidence references and report SHA-256.")
            report=json.loads(Path(download.value.path()).read_text())
            independently_canonical=json.dumps(report["report"],ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
            assert digest(independently_canonical)==report["sha256"],"Export report SHA-256 mismatch"
            payload=report["report"]
            assert len(payload["evidence_references"])==3 and len(payload["evidence"])==3
            assert first_sha in {r["record_digest"] for r in payload["evidence_references"]}
            assert payload["case"]["rationale"]==rationale and payload["case"]["status"]=="investigate"
            assert payload["tasks"][0]["verification"]==retest and payload["tasks"][0]["status"]=="reviewed"
            assert {"created","evidence added","human disposition","task assigned","human retest recorded"}.issubset({r["action"] for r in payload["audit"]})
            assert payload["limitations"].startswith("Human dispositions and retests are attestations")
            if screenshots:
                page.screenshot(path=str(screenshots/f"project-x-{profile}-case.png"),full_page=True,animations="disabled")
            assert not errors, errors
            assert not failed, failed
            assert not external, external
        finally:
            ctx.close()

    # Real server restart, new workspace instance and new authenticated browser context.
    with local_session(db) as url:
        ctx,page,errors,failed,external=page_in(browser,url,viewport)
        try:
            expect(page.locator("#metrics .metric strong")).to_have_text(["4","2","1","0"])
            navigation(page,"04 Case workspace")
            page.get_by_role("button",name=case_title).click()
            expect(page.locator("#caseDetail article.row")).to_have_count(3)
            expect(page.get_by_label("Evidence-based rationale")).to_have_value(rationale)
            expect(page.get_by_text(retest,exact=True)).to_be_visible()
            overflow(page,"reopened persisted case",dims)
            assert not errors,errors
            assert not failed,failed
            assert not external,external
        finally:
            ctx.close()
    return {"profile":profile,"viewport":viewport,"elapsed_seconds":round(time.perf_counter()-start,3),"layout_stages":len(dims),
            "max_horizontal_overflow_px":max(0,max(w-v for _,w,v in dims)),
            "evidence_refs":3,"external_requests":0,"unexpected_errors":0}


def main():
    executable=os.environ.get("PX_CHROMIUM")
    screenshots=Path(os.environ["PX_SCREENSHOTS"]) if os.environ.get("PX_SCREENSHOTS") else None
    if screenshots:screenshots.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(prefix="project-x-browser-") as tmp, sync_playwright() as pw:
        args=["--no-sandbox","--disable-dev-shm-usage"] if sys.platform.startswith("linux") else []
        browser=pw.chromium.launch(headless=True, executable_path=executable or None, args=args)
        try:
            results=[one_workflow(browser,Path(tmp)/f"{name}.sqlite",viewport,screenshots,name)
                     for name,viewport in (("desktop",{"width":1440,"height":900}),("mobile",{"width":390,"height":844}))]
            print(json.dumps({"browser":browser.version,"results":results,"disclaimer":"Scripted synthetic acceptance; elapsed times are automation duration, not human analyst time."},indent=2))
        finally:
            browser.close()


if __name__=="__main__":
    main()
