from __future__ import annotations

import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright  # noqa: F401
except ImportError:
    sync_playwright = None

from agent_engineering_toolkit.visual import inspect_url


class DefectivePageHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/":
            body = b"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Intentional QA fixture</title>
<style>body { min-width: 1200px; font-family: sans-serif; }</style></head>
<body>
  <main>
    <button></button>
    <input type="text">
    <img src="/missing-image.png">
    <p style="color: rgb(220, 220, 220)">Low contrast sample text</p>
  </main>
</body>
</html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        return


class VisualInspectionTests(unittest.TestCase):
    @unittest.skipIf(sync_playwright is None, "Playwright is not installed")
    def test_real_browser_detects_seeded_visual_and_accessibility_defects(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            server = ThreadingHTTPServer(("127.0.0.1", 0), DefectivePageHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/"
                result = inspect_url(
                    root,
                    url,
                    [(375, 812), (1440, 900)],
                    "chromium",
                    timeout_ms=10000,
                )
                self.assertTrue(result["navigation_succeeded"])
                self.assertEqual(len(result["viewports"]), 2)
                kinds = {finding["kind"] for finding in result["findings"]}
                self.assertIn("horizontal-overflow", kinds)
                self.assertIn("missing-accessible-name", kinds)
                self.assertIn("form-control-unlabelled", kinds)
                self.assertIn("image-alt-missing", kinds)
                self.assertIn("image-load-failure", kinds)
                self.assertIn("low-contrast", kinds)
                for viewport in result["viewports"]:
                    screenshot = root / viewport["screenshot"]
                    self.assertTrue(screenshot.is_file())
                    self.assertGreater(screenshot.stat().st_size, 0)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


    def test_plain_http_hostname_prefix_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                inspect_url(Path(directory), "http://127.0.0.1.attacker.invalid/", [], "chromium", 1000)

    def test_embedded_credentials_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                inspect_url(Path(directory), "https://user:password@example.test/", [], "chromium", 1000)

    def test_invalid_port_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                inspect_url(Path(directory), "http://localhost:99999/", [], "chromium", 1000)

if __name__ == "__main__":
    unittest.main()
