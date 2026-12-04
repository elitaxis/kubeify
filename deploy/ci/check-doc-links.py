#!/usr/bin/env python3
"""Checks relative links in README.md and docs/**/*.md: the target file must
exist and a `#fragment` must name a heading (GitHub's slug rules) or an
explicit `<a id="...">` in the target. External links are not fetched.

    python3 deploy/ci/check-doc-links.py        # from the repository root
"""
import pathlib
import re
import sys
import unicodedata

ROOT = pathlib.Path(__file__).resolve().parents[2]
LINK = re.compile(r"(?<!!)\[(?:[^\[\]]|\[[^\]]*\])*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
ANCHOR = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"")


def slug(text: str) -> str:
    """GitHub's heading anchor: lowercase, drop punctuation, spaces to '-'."""
    text = re.sub(r"<[^>]+>", "", text)  # inline HTML such as <a id>
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)  # links keep their text
    out = []
    for ch in text.lower():
        cat = unicodedata.category(ch)
        if ch in " -":
            out.append("-" if ch == " " else ch)
        elif ch == "_" or cat[0] in ("L", "N"):
            out.append(ch)
    return "".join(out)


def strip_code(lines):
    """Lines outside fenced code blocks, with inline code removed."""
    fence = None
    for n, line in enumerate(lines, 1):
        m = re.match(r"^\s*(```|~~~)", line)
        if m:
            fence = None if fence == m.group(1) else (fence or m.group(1))
            continue
        if fence is None:
            yield n, re.sub(r"`[^`]*`", "", line)


def anchors(path: pathlib.Path, cache={}):
    if path not in cache:
        seen, found = {}, set()
        for _, line in strip_code(path.read_text(encoding="utf-8").splitlines()):
            found.update(ANCHOR.findall(line))
            m = HEADING.match(line)
            if m:
                base = slug(m.group(2))
                k = seen.get(base, 0)
                seen[base] = k + 1
                found.add(base if k == 0 else f"{base}-{k}")
        # Raw lines too: anchors may sit inside inline code-free list items.
        for line in path.read_text(encoding="utf-8").splitlines():
            found.update(ANCHOR.findall(line))
        cache[path] = found
    return cache[path]


def main() -> int:
    files = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
    errors = 0
    for md in files:
        for n, line in strip_code(md.read_text(encoding="utf-8").splitlines()):
            for target in LINK.findall(line):
                if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("//"):
                    continue  # external (http:, https:, mailto:, ...)
                path_part, _, frag = target.partition("#")
                dest = (md.parent / path_part).resolve() if path_part else md
                where = f"{md.relative_to(ROOT)}:{n}"
                if not dest.exists():
                    print(f"{where}: missing file {target}")
                    errors += 1
                    continue
                if frag and dest.suffix == ".md" and frag not in anchors(dest):
                    print(f"{where}: no anchor #{frag} in {dest.relative_to(ROOT)}")
                    errors += 1
    print(f"{len(files)} files checked, {errors} broken link(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
