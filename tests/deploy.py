"""Check a loopback Nginx deployment without sending a file to the server."""
import sys
from http.client import HTTPConnection

from ui import inspect_page, sync_playwright

port = int(sys.argv[1])
for path in ('/', '/healthz', '/.env', '/.git/config', '/docs/', '/vendor/', '/backup.sql',
             '/ls', '/Infector.asm', '/nginx.conf', '/README.md', '/tests/ui.py'):
    conn = HTTPConnection('127.0.0.1', port, timeout=5)
    conn.request('GET', path)
    response = conn.getresponse()
    assert response.status == (200 if path in ('/', '/healthz') else 404), (path, response.status)
    assert response.getheader('X-Content-Type-Options') == 'nosniff'
    assert response.getheader('X-Frame-Options') == 'DENY'
    assert response.getheader('Referrer-Policy') == 'no-referrer'
    assert "connect-src 'none'" in response.getheader('Content-Security-Policy', '')
    if path == '/healthz':
        assert response.read().strip() == b'ok'
    conn.close()
print('Health, headers and private paths passed')
with sync_playwright() as pw:
    browser = pw.chromium.launch()
    url = f'http://127.0.0.1:{port}/'
    inspect_page(browser, url, 1280, 'desktop', 'no-preference')
    inspect_page(browser, url, 390, 'mobile', 'reduce')
    browser.close()
