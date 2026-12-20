#!/usr/bin/env python3
"""Check the skill's documentation: SKILL.md frontmatter and size, relative
links and their #anchors, and the syntax of every bash, json, toml and python
code block. Standard library only. Usage: python3 tools/check_docs.py"""
from __future__ import annotations

import collections
import json
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
SKILL = ROOT / "live-defense"
ALLOWED_KEYS = {"name", "description", "license", "allowed-tools", "metadata", "compatibility"}
FENCE = re.compile(r"^```(\w*)\n(.*?)^```", re.S | re.M)
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
problems: list[str] = []


def fail(where, msg):
    problems.append("%s: %s" % (where, msg))


def frontmatter(text):
    """Just enough YAML for this frontmatter: top-level scalars and one nested map."""
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        return None
    data, current = {}, None
    for line in m.group(1).splitlines():
        if not line.strip():
            continue
        if line.startswith("  ") and current:
            key, _, value = line.strip().partition(":")
            data[current][key] = value.strip().strip('"')
            continue
        key, _, value = line.partition(":")
        value = value.strip()
        if value:
            data[key] = json.loads(value) if value.startswith('"') else value
            current = None
        else:
            data[key], current = {}, key
    return data


def slug(heading, seen):
    s = re.sub(r"[^\w\- ]", "", heading.strip().lower().replace("`", "")).replace(" ", "-")
    n = seen[s]
    seen[s] += 1
    return s if n == 0 else "%s-%d" % (s, n)


def anchors(path):
    text = re.sub(FENCE, "", path.read_text())
    seen = collections.Counter()
    return {slug(m.group(1), seen) for m in re.finditer(r"^#{1,6} +(.+?) *$", text, re.M)}


def check_skill_md():
    text = (SKILL / "SKILL.md").read_text()
    fm = frontmatter(text)
    if fm is None:
        return fail("SKILL.md", "no YAML frontmatter")
    extra = set(fm) - ALLOWED_KEYS
    if extra:
        fail("SKILL.md", "unexpected frontmatter keys %s" % sorted(extra))
    if fm.get("name") != SKILL.name:
        fail("SKILL.md", "name must be %r" % SKILL.name)
    desc = fm.get("description", "")
    if not desc or len(desc) > 1024 or "<" in desc or ">" in desc:
        fail("SKILL.md", "description must be 1-1024 characters without < or > (has %d)" % len(desc))
    lines = len(text.splitlines())
    if lines >= 500:
        fail("SKILL.md", "%d lines; keep it under 500" % lines)


def check_markdown(path):
    rel = path.relative_to(ROOT)
    text = path.read_text()
    if path.parent.name == "references" and len(text.splitlines()) > 300 and "## Contents" not in text:
        fail(rel, "over 300 lines without a Contents section")
    prose = re.sub(FENCE, "", text)
    for target in LINK.findall(prose):
        if re.match(r"^[a-z]+:", target):
            continue
        file_part, _, anchor = target.partition("#")
        dest = (path.parent / file_part).resolve() if file_part else path
        if not dest.exists():
            fail(rel, "broken link %s" % target)
        elif anchor and dest.suffix == ".md" and anchor not in anchors(dest):
            fail(rel, "missing anchor %s" % target)
    for m in FENCE.finditer(text):
        lang, body = m.group(1).lower(), m.group(2)
        line = text[:m.start()].count("\n") + 1
        try:
            if lang == "bash":
                r = subprocess.run(["bash", "-n"], input=body, text=True, capture_output=True, check=False)
                if r.returncode:
                    raise ValueError(r.stderr.strip())
            elif lang == "json":
                json.loads(body)
            elif lang == "toml":
                tomllib.loads(body)
            elif lang == "python":
                compile(body, str(rel), "exec")
        except (ValueError, SyntaxError, tomllib.TOMLDecodeError) as exc:
            fail("%s:%d" % (rel, line), "%s block: %s" % (lang, str(exc).splitlines()[0]))


def main():
    check_skill_md()
    docs = sorted(SKILL.rglob("*.md")) + sorted(ROOT.glob("*.md"))
    for md in docs:
        check_markdown(md)
    tomllib.loads((SKILL / "assets" / "policy.example.toml").read_text())
    for p in problems:
        print("FAIL", p)
    print("%d markdown files checked, %d problems" % (len(docs), len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
