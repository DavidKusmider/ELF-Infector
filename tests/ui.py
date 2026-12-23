"""Run python3 tests/ui.py with Playwright Chromium installed. Optional: SHOTS=directory."""
import os
import subprocess
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def inspect_page(browser, url, width, label, motion):
    page = browser.new_page(viewport={'width': width, 'height': 850}, reduced_motion=motion)
    errors, requests = [], []
    page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
    page.on('requestfailed', lambda req: errors.append(req.url))
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.on('request', lambda req: requests.append(req.url))
    page.add_init_script("addEventListener('securitypolicyviolation', e => console.error(e.violatedDirective))")
    page.goto(url)
    page.evaluate('document.fonts.ready')
    assert all(r.startswith(url) for r in requests)
    requests.clear()
    for theme in ('dark', 'light'):
        if theme == 'light':
            page.click('#theme')
        expect(page.locator('html')).to_have_attribute('data-theme', theme)
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        if os.getenv('SHOTS'):
            page.screenshot(path=Path(os.environ['SHOTS']) / f'{label}-{theme}.png', full_page=True)
        for key in ('learn', 'reference'):
            page.click(f'[data-open={key}]')
            expect(page.locator('#' + key)).to_be_visible()
            page.get_by_text('Close', exact=True).filter(visible=True).click()
        with page.expect_file_chooser() as picker:
            page.click('#open')
        source = Path('/usr/bin/ls').resolve()
        picker.value.set_files(source)
        expect(page.locator('#name')).to_have_text(source.name)
        expect(page.locator('#count')).to_have_text(str(int.from_bytes(source.read_bytes()[56:58], 'little')))
        for data in (b'not elf', source.read_bytes()[:64]):
            page.set_input_files('#file', {'name': 'x' * 100, 'mimeType': 'application/octet-stream', 'buffer': data})
            expect(page.locator('#message')).to_contain_text('Expected' if len(data) < 64 else 'table')
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        page.click('#sample')
        expect(page.locator('#name')).to_have_text('/usr/bin/ls')
        expect(page.locator('#facts')).to_be_visible()
    page.close()
    assert not errors and not requests, (errors, requests)
    print(label, 'passed')


if __name__ == '__main__':
    subprocess.run([sys.executable, 'tests/native.py'], cwd=ROOT, check=True)
    handler = partial(SimpleHTTPRequestHandler, directory=str(ROOT / 'web'))
    with ThreadingHTTPServer(('127.0.0.1', 0), handler) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        browser = pw.chromium.launch()
        url = f'http://127.0.0.1:{server.server_port}/'
        inspect_page(browser, url, 1280, 'desktop', 'no-preference')
        inspect_page(browser, url, 390, 'mobile', 'reduce')
        browser.close()
        server.shutdown()
