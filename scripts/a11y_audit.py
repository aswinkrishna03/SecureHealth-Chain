"""
SecureHealth Chain - Static WCAG 2.2 Accessibility Audit for backend/static/index.html

Checks:
- Document language (<html lang>) and non-empty <title>
- Landmark presence (<header>, <nav>, <main>)
- Viewport meta allows pinch-zoom (no user-scalable=no / maximum-scale=1)
- All non-hidden <input>, <select>, <textarea> have an explicit <label for>,
  wrapped <label>, aria-label, or aria-labelledby
- All <img> elements carry an alt attribute
- Presence of alert/status live regions
"""

import json
import re
from pathlib import Path

HTML_PATH = Path(__file__).resolve().parents[1] / "backend" / "static" / "index.html"


def audit_html(html: str) -> dict:
    issues = []

    if not re.search(r'<html[^>]+lang="[^"]+"', html):
        issues.append({"rule": "html-lang", "detail": "Missing lang attribute on <html>."})
    if not re.search(r"<title>\s*\S.*?</title>", html, re.S):
        issues.append({"rule": "doc-title", "detail": "Missing or empty <title>."})
    for tag in ("header", "nav", "main"):
        if f"<{tag}" not in html:
            issues.append({"rule": "landmark", "detail": f"Missing <{tag}> landmark."})
    vp = re.search(r'<meta[^>]+name="viewport"[^>]+content="([^"]+)"', html)
    if vp and ("user-scalable=no" in vp.group(1).lower() or "maximum-scale=1" in vp.group(1).lower()):
        issues.append({"rule": "zoom-disabled", "detail": "Viewport disables pinch-to-zoom."})

    # Collect explicit <label for="..."> and wrapped <label>...</label> spans
    for_labels = set(re.findall(r'<label[^>]+for="([^"]+)"', html))
    wrapped_ranges = [(m.start(), m.end()) for m in re.finditer(r"<label\b[^>]*>.*?</label>", html, re.S)]

    unlabelled = []
    for m in re.finditer(r"<(input|select|textarea)\b([^>]*)>", html, re.S):
        tag, attrs = m.group(1), m.group(2)
        if re.search(r'type="hidden"', attrs):
            continue
        if "aria-label=" in attrs or "aria-labelledby=" in attrs:
            continue
        id_m = re.search(r'id="([^"]+)"', attrs)
        cid = id_m.group(1) if id_m else ""
        if cid and cid in for_labels:
            continue
        if any(s <= m.start() <= e for s, e in wrapped_ranges):
            continue
        unlabelled.append({"tag": tag, "id": cid or "(no id)"})

    if unlabelled:
        issues.append({"rule": "form-labels", "count": len(unlabelled), "controls": unlabelled})

    imgs_no_alt = [
        m.group(0)[:80]
        for m in re.finditer(r"<img\b([^>]*)>", html)
        if "alt=" not in m.group(1)
    ]
    if imgs_no_alt:
        issues.append({"rule": "img-alt", "count": len(imgs_no_alt), "details": imgs_no_alt})

    has_live = ('role="alert"' in html) or ('role="status"' in html) or ("aria-live=" in html)
    if not has_live:
        issues.append({"rule": "live-regions", "detail": "No role=alert/status or aria-live region found."})

    return {
        "passed": len(issues) == 0,
        "issue_count": len(issues),
        "issues": issues,
        "labelled_controls_explicit": len(for_labels),
        "unlabelled_controls": len(unlabelled),
    }


def main():
    report = audit_html(HTML_PATH.read_text(encoding="utf-8"))
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
