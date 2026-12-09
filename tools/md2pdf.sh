#!/usr/bin/env bash
# Render a Markdown doc in docs/ to PDF (pandoc -> HTML -> wkhtmltopdf).
#   tools/md2pdf.sh docs/FINAL_REPORT.md docs/Final_Report.pdf
set -euo pipefail
in=$1 out=$2
dir=$(cd "$(dirname "$in")" && pwd)
css=$(mktemp --suffix=.css)
html="$dir/.render_$$.html"
trap 'rm -f "$css" "$html"' EXIT
cat >"$css" <<'CSS'
body { font-family: "DejaVu Sans", sans-serif; font-size: 10.5pt; line-height: 1.42; color: #191919; max-width: 100%; }
h1 { font-size: 20pt; margin: 0 0 6pt; }
h2 { font-size: 14pt; margin: 18pt 0 6pt; padding-bottom: 3pt; border-bottom: 1px solid #d0d0d0; page-break-after: avoid; }
h3 { font-size: 11.5pt; margin: 12pt 0 4pt; page-break-after: avoid; }
p, li { margin: 4pt 0; }
code { font-family: "DejaVu Sans Mono", monospace; font-size: 9pt; background: #f3f3f3; padding: 0 2px; }
pre { background: #f6f6f6; border: 1px solid #e2e2e2; padding: 6pt 8pt; font-size: 7.6pt; line-height: 1.3;
      white-space: pre-wrap; page-break-inside: avoid; }
pre code { background: none; padding: 0; font-size: 7.6pt; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt; font-size: 9pt; page-break-inside: avoid; }
th, td { border: 1px solid #d0d0d0; padding: 3pt 5pt; vertical-align: top; text-align: left; }
th { background: #eef2f7; }
img { max-width: 86%; display: block; margin: 6pt auto 2pt; page-break-inside: avoid; }
hr { border: 0; border-top: 1px solid #d0d0d0; margin: 10pt 0; }
CSS
pandoc "$in" -f gfm -t html5 -s --metadata title="$(head -1 "$in" | sed 's/^# //')" -c "$css" -o "$html"
sed -i 's|<header id="title-block-header">.*</header>||; /<header id="title-block-header">/,/<\/header>/d' "$html"
wkhtmltopdf -q --enable-local-file-access --page-size Letter -T 16mm -B 16mm -L 16mm -R 16mm \
  --footer-center "[page] / [topage]" --footer-font-size 8 --footer-font-name "DejaVu Sans" "$html" "$out" 2>/dev/null || true
test -s "$out"
