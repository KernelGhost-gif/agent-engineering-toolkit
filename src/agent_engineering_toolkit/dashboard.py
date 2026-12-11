"""Read-only, loopback-only dashboard served from local recorded state."""

from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from .store import StateStore


def _page(data: dict[str, Any]) -> str:
    contract = data["contract"] or {}
    counts = data["counts"]
    title = html.escape(contract.get("objective", "No active task contract"))
    cards = [
        ("Claims", counts["claims"]),
        ("Claims with evidence", counts["verified_claims"]),
        ("Unverified claims", counts["unverified_claims"]),
        ("Contradicted claims", counts["contradicted_claims"]),
        ("Test runs", counts["tests"]),
        ("Failing tests", counts["failed_tests"]),
        ("UI findings", counts["findings"]),
        ("Blocked operations", counts["blocked_operations"]),
    ]
    card_html = "".join(
        f'<article class="metric"><span>{html.escape(str(label))}</span><strong>{value}</strong></article>'
        for label, value in cards
    )
    claims = "".join(
        "<tr>"
        f"<td>{html.escape(claim['text'])}</td>"
        f"<td>{html.escape(claim['classification'])}</td>"
        f"<td>{len(claim.get('evidence_ids', []))}</td>"
        "</tr>"
        for claim in data["claims"]
    ) or '<tr><td colspan="3" class="muted">No claims recorded.</td></tr>'
    tests = "".join(
        "<tr>"
        f"<td>{html.escape(' '.join(run.get('command', [])))}</td>"
        f"<td>{html.escape(run.get('result', 'UNKNOWN'))}</td>"
        f"<td>{html.escape(str(run.get('exit_code')))}</td>"
        f"<td>{html.escape(run.get('timestamp', ''))}</td>"
        "</tr>"
        for run in data["tests"]
    ) or '<tr><td colspan="4" class="muted">No test executions recorded.</td></tr>'
    events = "".join(
        "<tr>"
        f"<td>{html.escape(event.get('classification', 'UNKNOWN'))}</td>"
        f"<td>{html.escape(event.get('operation', ''))}</td>"
        f"<td>{html.escape(event.get('target') or 'unavailable')}</td>"
        f"<td>{html.escape(event.get('reason', ''))}</td>"
        "</tr>"
        for event in reversed(data["events"])
    ) or '<tr><td colspan="4" class="muted">No policy events recorded.</td></tr>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent Engineering Toolkit</title>
<style>
:root{{--bg:#0b1018;--panel:#121c29;--line:#25374a;--text:#e8f0f8;--muted:#9fb0c1;--accent:#7dd3fc}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(ellipse at 12% 0%,#173147 0,transparent 36%),var(--bg);color:var(--text);font:15px/1.55 Inter,ui-sans-serif,system-ui,sans-serif}}
main{{max-width:1240px;margin:auto;padding:38px 24px 64px}}header{{display:flex;justify-content:space-between;gap:24px;align-items:flex-start;margin-bottom:30px}}
.kicker{{color:var(--accent);font-size:12px;letter-spacing:.16em;text-transform:uppercase;font-weight:700}}
h1{{font-size:clamp(25px,4vw,38px);letter-spacing:-.04em;line-height:1.1;margin:8px 0 10px}}.subtitle{{color:var(--muted);max-width:760px}}
.pill{{border:1px solid var(--line);border-radius:99px;padding:7px 12px;color:var(--muted);white-space:nowrap;font-size:12px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:24px 0}}
.metric,.panel{{background:linear-gradient(145deg,rgba(24,39,55,.96),rgba(14,23,34,.96));border:1px solid var(--line);border-radius:15px}}
.metric{{padding:16px;min-height:96px}}.metric span{{display:block;color:var(--muted);font-size:12px}}.metric strong{{display:block;font-size:29px;letter-spacing:-.04em;margin-top:8px}}
.panel{{padding:19px;margin-top:16px;overflow:hidden}}h2{{font-size:17px;margin:0 0 12px}}.objective{{color:#d6e4ef;white-space:pre-wrap}}
table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{text-align:left;padding:10px 9px;border-bottom:1px solid var(--line);vertical-align:top}}th{{color:var(--muted);font-weight:600}}td{{overflow-wrap:anywhere}}.muted{{color:var(--muted)}}
footer{{margin-top:24px;color:var(--muted);font-size:12px}}
@media(max-width:650px){{main{{padding:25px 14px 48px}}header{{display:block}}.pill{{display:inline-block;margin-top:12px}}}}
</style></head><body><main>
<header><div><div class="kicker">Agent Engineering Toolkit · local state</div>
<h1>Engineering control panel</h1><div class="subtitle">{title}</div></div>
<div class="pill">Read-only · localhost</div></header>
<section class="grid">{card_html}</section>
<section class="panel"><h2>Task contract</h2><div class="objective">{html.escape(contract.get("objective", "No contract. Run aet init."))}</div>
<p class="muted">Allowed paths: {html.escape(", ".join(contract.get("allowed_paths", [])) or "not set")}</p>
<p class="muted">Acceptance criteria: {html.escape("; ".join(contract.get("acceptance_criteria", [])) or "not recorded")}</p></section>
<section class="panel"><h2>Claims and evidence</h2><table><thead><tr><th>Claim</th><th>Classification</th><th>Evidence links</th></tr></thead><tbody>{claims}</tbody></table></section>
<section class="panel"><h2>Recorded test executions</h2><table><thead><tr><th>Command</th><th>Result</th><th>Exit code</th><th>Timestamp</th></tr></thead><tbody>{tests}</tbody></table></section>
<section class="panel"><h2>Recent policy decisions</h2><table><thead><tr><th>Class</th><th>Operation</th><th>Target</th><th>Reason</th></tr></thead><tbody>{events}</tbody></table></section>
<footer>Indicators are derived from local .aet state. No remote telemetry is sent.</footer>
</main></body></html>"""


def serve_dashboard(store: StateStore, host: str, port: int) -> int:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlparse(self.path).path
            data = store.dashboard_data()
            if path == "/api/status":
                body = json.dumps(data, ensure_ascii=False).encode("utf-8")
                content_type = "application/json; charset=utf-8"
            elif path == "/":
                body = _page(data).encode("utf-8")
                content_type = "text/html; charset=utf-8"
            else:
                body = b"Not found"
                content_type = "text/plain; charset=utf-8"
                self.send_response(404)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    try:
        server = ThreadingHTTPServer((host, port), Handler)
    except OSError as error:
        print(f"Could not start dashboard at {host}:{port}: {error}")
        return 1
    print(f"Read-only dashboard: http://{host}:{server.server_port}/")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
