#!/usr/bin/env python3
"""Render a Markdown file to the b10coin.com house style.

A deliberately small converter for the subset this repository writes: headings,
paragraphs, pipe tables, bullet and numbered lists, fenced code, rules, and the
inline forms **bold**, `code`, [link](url). Every other byte is passed through
escaped, so a stray asterisk cannot become markup.

Usage: md2site.py IN.md OUT.html "Page title" "Description"
"""
import html
import re
import sys


def inline(s: str) -> str:
    s = html.escape(s, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", s)
    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', s)
    return s


def cells(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip() for c in line.split("|")]


def is_sep(line: str) -> bool:
    c = cells(line)
    return bool(c) and all(re.fullmatch(r":?-{2,}:?", x or "") for x in c) and "|" in line


def render(md: str) -> str:
    out: list[str] = []
    lines = md.splitlines()
    i = 0
    in_code = False
    list_open = None  # "ul" | "ol" | None
    para: list[str] = []

    def flush_para() -> None:
        nonlocal para
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para = []

    def close_list() -> None:
        nonlocal list_open
        if list_open:
            out.append(f"</{list_open}>")
            list_open = None

    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            flush_para()
            close_list()
            if in_code:
                out.append("</code></pre>")
            else:
                out.append("<pre><code>")
            in_code = not in_code
            i += 1
            continue
        if in_code:
            out.append(html.escape(line))
            i += 1
            continue

        if not line.strip():
            flush_para()
            close_list()
            i += 1
            continue

        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            flush_para()
            close_list()
            level = len(m.group(1))
            out.append(f"<h{level}>{inline(m.group(2))}</h{level}>")
            i += 1
            continue

        if re.fullmatch(r"-{3,}", line.strip()):
            flush_para()
            close_list()
            out.append("<hr>")
            i += 1
            continue

        # table: a pipe row followed by a separator row
        if line.strip().startswith("|") and i + 1 < len(lines) and is_sep(lines[i + 1]):
            flush_para()
            close_list()
            head = cells(line)
            i += 2
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(cells(lines[i]))
                i += 1
            out.append('<div class="tw"><table>')
            if any(h.strip() for h in head):
                out.append("<thead><tr>" + "".join(f"<th>{inline(h)}</th>" for h in head) + "</tr></thead>")
            out.append("<tbody>")
            for r in rows:
                r += [""] * (len(head) - len(r))
                out.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r[: len(head)]) + "</tr>")
            out.append("</tbody></table></div>")
            continue

        m = re.match(r"^\s*[-*]\s+(.*)$", line)
        if m:
            flush_para()
            if list_open != "ul":
                close_list()
                out.append("<ul>")
                list_open = "ul"
            out.append(f"<li>{inline(m.group(1))}</li>")
            i += 1
            continue

        m = re.match(r"^\s*(\d+)\.\s+(.*)$", line)
        if m:
            flush_para()
            if list_open != "ol":
                close_list()
                out.append("<ol>")
                list_open = "ol"
            out.append(f"<li>{inline(m.group(2))}</li>")
            i += 1
            continue

        if line.startswith(">"):
            flush_para()
            close_list()
            out.append("<blockquote>" + inline(line.lstrip("> ").strip()) + "</blockquote>")
            i += 1
            continue

        para.append(line.strip())
        i += 1

    flush_para()
    close_list()
    return "\n".join(out)


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{desc}">
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="theme-color" content="#0a0c0f">
<style>
  :root{{--bg:#0a0c0f;--panel:#11151a;--line:#1e252d;--ink:#e9eff5;
    --muted:#8b98a5;--dim:#5b6875;--accent:#7cc4ff;--ok:#3ddc97;
    --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}}
  *{{box-sizing:border-box}}
  body{{margin:0;background:
      radial-gradient(1100px 520px at 78% -8%, #16222e 0%, transparent 62%),
      radial-gradient(800px 420px at 8% 4%, #131a22 0%, transparent 58%),
      var(--bg);color:var(--ink);
    font:16px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;
    -webkit-font-smoothing:antialiased}}
  .wrap{{max-width:860px;margin:0 auto;padding:0 24px 96px}}
  nav{{display:flex;justify-content:space-between;align-items:center;padding:22px 0;font-size:14px;
    border-bottom:1px solid var(--line)}}
  nav .brand{{font-weight:650;display:inline-flex;align-items:center;gap:9px;color:var(--ink);text-decoration:none}}
  nav .brand b{{color:var(--accent)}}
  nav a{{color:var(--muted);text-decoration:none;margin-left:22px}}
  nav a:hover{{color:var(--ink)}}
  article{{padding-top:40px}}
  h1{{font-size:clamp(30px,4.6vw,44px);line-height:1.1;letter-spacing:-1.4px;margin:0 0 8px;font-weight:680}}
  h2{{font-size:24px;letter-spacing:-.6px;margin:44px 0 10px;padding-top:18px;border-top:1px solid var(--line)}}
  h3{{font-size:18px;letter-spacing:-.2px;margin:28px 0 8px;color:#cfdae4}}
  h4{{font-size:15px;margin:22px 0 6px;color:var(--muted)}}
  p{{color:#c2ccd6;margin:12px 0}}
  a{{color:var(--accent)}}
  strong{{color:var(--ink)}}
  code{{font:13.5px var(--mono);background:#0d1116;border:1px solid var(--line);
    padding:1px 5px;border-radius:5px;color:#cfe6ff}}
  pre{{background:#0d1116;border:1px solid var(--line);border-radius:10px;padding:14px 16px;
    overflow:auto;margin:16px 0}}
  pre code{{background:none;border:0;padding:0;font-size:13px;line-height:1.55;color:#cfe6ff}}
  hr{{border:0;border-top:1px solid var(--line);margin:34px 0}}
  ul,ol{{color:#c2ccd6;padding-left:22px}}
  li{{margin:6px 0}}
  blockquote{{margin:16px 0;padding:2px 16px;border-left:2px solid var(--accent);color:var(--muted)}}
  .tw{{overflow-x:auto;margin:18px 0;border:1px solid var(--line);border-radius:12px}}
  table{{border-collapse:collapse;width:100%;font-size:14.5px}}
  th,td{{text-align:left;padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:top}}
  th{{font:600 10.5px/1.3 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--dim);
    background:#0e1217;white-space:nowrap}}
  tbody tr:last-child td{{border-bottom:0}}
  td{{color:#c2ccd6}}
  footer{{margin-top:56px;padding-top:20px;border-top:1px solid var(--line);color:var(--dim);font-size:13px}}
</style>
</head>
<body>
<div class="wrap">
<nav>
  <a class="brand" href="/">b10<b>coin</b></a>
  <span><a href="/">home</a><a href="/live/">live chain</a><a href="/report.html">report</a></span>
</nav>
<article>
{body}
</article>
<footer>b10coin — a testnet for small computers. This page is static; the chain it describes is
stopped at height 21,000,230.</footer>
</div>
</body>
</html>
"""


def main() -> None:
    src, dst, title, desc = sys.argv[1:5]
    md = open(src, encoding="utf-8").read()
    html_out = PAGE.format(title=html.escape(title), desc=html.escape(desc, quote=True), body=render(md))
    open(dst, "w", encoding="utf-8").write(html_out)
    print(f"{dst}: {len(html_out)} bytes")


if __name__ == "__main__":
    main()
