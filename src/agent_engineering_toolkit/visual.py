"""Optional real-browser UI inspection using Playwright."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

_AUDIT_SCRIPT = r"""
() => {
  const findings = [];
  const rect = (element) => {
    const r = element.getBoundingClientRect();
    return {x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height)};
  };
  const visible = (element) => {
    const s = getComputedStyle(element);
    const r = element.getBoundingClientRect();
    return s.display !== "none" && s.visibility !== "hidden" && r.width > 0 && r.height > 0;
  };
  const nameOf = (element) => (
    element.getAttribute("aria-label") ||
    element.getAttribute("aria-labelledby")?.split(/\s+/).map(id => document.getElementById(id)?.innerText || "").join(" ").trim() ||
    element.innerText?.trim() ||
    element.getAttribute("title") ||
    element.getAttribute("alt") ||
    ""
  );
  if (document.documentElement.scrollWidth > window.innerWidth + 2) {
    findings.push({
      kind: "horizontal-overflow", severity: "MEDIUM",
      title: "Document exceeds viewport width",
      selector: "html",
      actual: "scrollWidth=" + document.documentElement.scrollWidth + ", innerWidth=" + window.innerWidth,
      expected: "No horizontal overflow at this viewport.", bounds: rect(document.documentElement)
    });
  }
  for (const element of document.querySelectorAll("button, a, input, select, textarea, [role=button]")) {
    if (!visible(element)) continue;
    const selector = element.id ? "#" + CSS.escape(element.id) : element.tagName.toLowerCase();
    if (element.matches("button,[role=button],a") && !nameOf(element)) {
      findings.push({
        kind: "missing-accessible-name", severity: "HIGH",
        title: "Interactive element has no accessible name",
        selector, actual: "No text, aria-label, labelledby, title, or alt name was found.",
        expected: "An accessible name that describes the control.", bounds: rect(element)
      });
    }
    if (element.matches("a") && !element.getAttribute("href")) {
      findings.push({
        kind: "anchor-without-href", severity: "MEDIUM",
        title: "Anchor has no destination", selector,
        actual: "Anchor has no href attribute.", expected: "A valid destination or a button semantic.",
        bounds: rect(element)
      });
    }
    if (element.matches("input,select,textarea") && !(
      element.labels?.length || element.getAttribute("aria-label") || element.getAttribute("aria-labelledby")
    )) {
      findings.push({
        kind: "form-control-unlabelled", severity: "HIGH",
        title: "Form control has no programmatic label", selector,
        actual: "No associated label or ARIA name was found.",
        expected: "A label or accessible name associated with the control.", bounds: rect(element)
      });
    }
  }
  for (const image of document.querySelectorAll("img")) {
    if (!image.hasAttribute("alt")) {
      findings.push({
        kind: "image-alt-missing", severity: "MEDIUM", title: "Image has no alt attribute",
        selector: image.id ? "#" + CSS.escape(image.id) : "img",
        actual: "The img element has no alt attribute.", expected: "An appropriate alt attribute.",
        bounds: rect(image)
      });
    }
    if (!image.complete || image.naturalWidth === 0) {
      findings.push({
        kind: "image-load-failure", severity: "MEDIUM", title: "Image did not load",
        selector: image.currentSrc || image.src || "img",
        actual: "complete=" + image.complete + ", naturalWidth=" + image.naturalWidth,
        expected: "Image resource loads successfully.", bounds: rect(image)
      });
    }
  }
  return {
    title: document.title,
    route: location.pathname + location.search,
    viewport: {width: innerWidth, height: innerHeight, devicePixelRatio},
    document: {scrollWidth: document.documentElement.scrollWidth, scrollHeight: document.documentElement.scrollHeight},
    findings
  };
}
"""


def inspect_url(
    root: Path,
    url: str,
    viewports: list[tuple[int, int]],
    browser_name: str,
    timeout_ms: int,
) -> dict[str, Any]:
    if not url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]", "https://")):
        raise ValueError("Visual inspection accepts localhost or HTTPS URLs only.")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as error:
        raise RuntimeError(
            "Playwright is not installed. Install with 'pip install -e \".[browser]\"' "
            "and then run 'playwright install chromium'."
        ) from error

    started = time.monotonic()
    run_id = str(uuid4())
    timestamp = datetime.now(UTC).isoformat(timespec="seconds")
    output_dir = root / ".aet" / "visual-runs" / run_id
    output_dir.mkdir(parents=True, exist_ok=True)
    all_findings: list[dict[str, Any]] = []
    viewport_results: list[dict[str, Any]] = []
    console_errors: list[str] = []
    page_errors: list[str] = []
    request_failures: list[dict[str, str]] = []
    http_errors: list[dict[str, Any]] = []
    navigation_succeeded = True
    navigation_error = None

    with sync_playwright() as playwright:
        browser_type = getattr(playwright, browser_name)
        browser = browser_type.launch(headless=True)
        page = browser.new_page()
        page.set_default_timeout(timeout_ms)
        page.on("console", lambda message: console_errors.append(message.text) if message.type == "error" else None)
        page.on("pageerror", lambda error: page_errors.append(str(error)))
        page.on("requestfailed", lambda request: request_failures.append(
            {"url": request.url, "error": request.failure or "request failed"}
        ))
        page.on("response", lambda response: http_errors.append(
            {"url": response.url, "status": response.status}
        ) if response.status >= 400 else None)
        try:
            response = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            if response is not None and response.status >= 400:
                http_errors.append({"url": response.url, "status": response.status})
            page.wait_for_timeout(250)
        except Exception as error:
            navigation_succeeded = False
            navigation_error = str(error)

        for width, height in viewports:
            page.set_viewport_size({"width": width, "height": height})
            if navigation_succeeded:
                page.wait_for_timeout(100)
                audit = page.evaluate(_AUDIT_SCRIPT)
                screenshot = output_dir / f"visual-{width}x{height}.png"
                page.screenshot(path=str(screenshot), full_page=True, animations="disabled")
                for finding in audit["findings"]:
                    all_findings.append(
                        {
                            "finding_id": str(uuid4()), "timestamp": timestamp,
                            "severity": finding["severity"], "title": finding["title"],
                            "kind": finding["kind"], "route": audit["route"],
                            "browser": browser_name, "viewport": f"{width}x{height}",
                            "selector": finding.get("selector"), "actual": finding.get("actual"),
                            "expected": finding.get("expected"), "bounds": finding.get("bounds"),
                            "source_file": None,
                            "source_location": "Unavailable: source maps or framework instrumentation were not supplied.",
                            "screenshot": str(screenshot.relative_to(root)),
                            "reproduction": f"Open {url} at {width}x{height}.",
                        }
                    )
                viewport_results.append(
                    {
                        "viewport": f"{width}x{height}", "title": audit["title"],
                        "route": audit["route"], "document": audit["document"],
                        "finding_count": len(audit["findings"]),
                        "screenshot": str(screenshot.relative_to(root)),
                    }
                )
            else:
                viewport_results.append({"viewport": f"{width}x{height}", "capture": "not available"})
        browser.close()

    for index, item in enumerate(console_errors):
        all_findings.append(
            {
                "finding_id": str(uuid4()), "timestamp": timestamp, "severity": "MEDIUM",
                "title": "Browser console error", "kind": "console-error", "route": url,
                "browser": browser_name, "viewport": None, "selector": None, "actual": item,
                "expected": "No uncaught browser console errors.", "source_file": None,
                "source_location": "Unavailable without source maps or browser-to-source mapping.",
                "screenshot": None, "reproduction": f"Open {url}; inspect console error {index + 1}.",
            }
        )
    for item in page_errors:
        all_findings.append(
            {
                "finding_id": str(uuid4()), "timestamp": timestamp, "severity": "HIGH",
                "title": "Uncaught page exception", "kind": "page-error", "route": url,
                "browser": browser_name, "viewport": None, "selector": None, "actual": item,
                "expected": "No uncaught page exceptions.", "source_file": None,
                "source_location": "Unavailable without source maps or browser-to-source mapping.",
                "screenshot": None, "reproduction": f"Open {url} and reproduce the recorded exception.",
            }
        )
    for item in request_failures + http_errors:
        all_findings.append(
            {
                "finding_id": str(uuid4()), "timestamp": timestamp, "severity": "MEDIUM",
                "title": "Failed network request", "kind": "network-error", "route": url,
                "browser": browser_name, "viewport": None, "selector": item.get("url"),
                "actual": json.dumps(item),
                "expected": "Required resources load without request failures.",
                "source_file": None, "source_location": "Unavailable from network telemetry alone.",
                "screenshot": None, "reproduction": f"Open {url}; reproduce request {item.get('url')}.",
            }
        )

    report = {
        "run_id": run_id, "timestamp": timestamp, "url": url, "browser": browser_name,
        "navigation_succeeded": navigation_succeeded, "navigation_error": navigation_error,
        "duration_seconds": round(time.monotonic() - started, 3),
        "viewports": viewport_results, "console_errors": console_errors,
        "page_errors": page_errors, "request_failures": request_failures,
        "http_errors": http_errors, "findings": all_findings,
        "limitations": [
            "This is a real browser run, not a source-level visual proof.",
            "Automated checks cover horizontal overflow, accessible names, form labels, image alt attributes and image loading, plus console and network errors.",
            "Controls are not clicked and forms are not submitted because those actions may mutate application data.",
            "Color contrast, screen-reader behavior, pixel-level alignment, and visual design judgment require specialist or manual review.",
            "Source file and line localization are unavailable unless the application exposes source maps or instrumentation.",
        ],
    }
    (output_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
