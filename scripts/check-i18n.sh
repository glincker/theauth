#!/bin/sh
# Keeps docs/i18n translations in step with the English README.
cd "$(dirname "$0")/.." || exit 1
python3 - <<'PY'
import glob, re, sys
en = open("README.md", encoding="utf-8").read()
bad = []
for path in sorted(glob.glob("docs/i18n/README.*.md")):
    text = open(path, encoding="utf-8").read()
    for block in re.findall(r"^```.*?^```", text, re.S | re.M):
        if block not in en:
            bad.append(f"{path}: code block differs from README.md: {block.splitlines()[1]}")
    if f'href="{path}"' not in en:
        bad.append(f"{path}: not linked from the README.md language switcher")
    prose = re.sub(r"^```.*?^```|<!--.*?-->|<p align.*?</p>|\]\([^)]*\)|https?://\S+", "", text, flags=re.S | re.M)
    for number in re.findall(r"\d+(?:\.\d+)?", prose):
        if number not in en:
            bad.append(f"{path}: number {number} is not in README.md")
print("\n".join(bad) or "translations match")
sys.exit(1 if bad else 0)
PY
