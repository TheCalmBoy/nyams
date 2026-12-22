#!/usr/bin/env python3
"""Inline vendor+css+app into dist/index.html — the single file Rust embeds via include_str!.

The dashboard server substitutes {{NONCE}} (CSP script nonce) and
{{CSRF}} (per-session token) when serving the page. Both placeholders
MUST survive the build: without {{CSRF}} the SPA cannot make any POST
(server rejects it), and without the nonce the CSP blocks every
inline script. Fail loudly instead of shipping a silently broken page.
"""
import pathlib
import sys

p = pathlib.Path(__file__).parent
html = (p / "index.html").read_text()


def inline(html, tag, replacement):
    if tag not in html:
        sys.exit(f"build: {tag!r} not found in index.html — refusing to ship a partial page")
    return html.replace(tag, replacement)


html = inline(html, '<link rel="stylesheet" href="styles.css">',
              "<style>\n" + (p / "styles.css").read_text() + "</style>")
for src in ["vendor/preact.min.js", "vendor/hooks.umd.js", "vendor/htm.umd.js", "app.js"]:
    html = inline(html, f'<script src="{src}"></script>',
                  '<script nonce="{{NONCE}}">\n' + (p / src).read_text() + "\n</script>")

for placeholder in ["{{NONCE}}", "{{CSRF}}"]:
    if placeholder not in html:
        sys.exit(f"build: {placeholder} placeholder missing from dist/index.html — "
                 "the dashboard server substitutes it per session; without it "
                 "the page is broken (CSP-blocked scripts / no CSRF token)")
if "const CSRF = '{{CSRF}}';" not in html:
    sys.exit("build: CSRF token declaration missing from dist/index.html")

(p / "dist").mkdir(exist_ok=True)
(p / "dist/index.html").write_text(html)
print("dist/index.html", len(html), "bytes")
