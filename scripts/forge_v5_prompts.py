"""Prompts for the Forge v5 arms: A raw code, B scanner evidence only, C code plus evidence.

Arm A uses the v2 user template unchanged. B and C change only the user message; the
system prompt, the `vulnerable:` suffix and the ` yes` / ` no` scoring are the same.

Every arm trains and is scored on the same rows: a row stays or goes by the length of its
arm A prompt (code only, 1024 tokens), whatever the arm's own prompt length is.
"""
import hashlib
import json
from pathlib import Path

from forge_source_server import USER_TEMPLATE

MODES = ("code", "evidence", "both")

EVIDENCE_ONLY_TEMPLATE = (
    "Below are static-analysis facts about one C function. The function body is not shown. "
    "Answer exactly one line: 'vulnerable: yes' or 'vulnerable: no'.\n\n{evidence}"
)
BOTH_SUFFIX = "\n\nStatic-analysis facts about this function:\n{evidence}"


def user_text(mode, code, evidence=None):
    """The user message for one row in one arm."""
    if mode == "code":
        return USER_TEMPLATE.format(code=code)
    if evidence is None:
        raise ValueError(f"mode {mode!r} needs evidence")
    if mode == "evidence":
        return EVIDENCE_ONLY_TEMPLATE.format(evidence=evidence)
    if mode == "both":
        return USER_TEMPLATE.format(code=code) + BOTH_SUFFIX.format(evidence=evidence)
    raise ValueError(f"unknown mode {mode!r}")


def code_sha1(code):
    return hashlib.sha1(code.encode("utf8")).hexdigest()


def load_evidence(path, rows):
    """Evidence text per row id. A row with no evidence, or evidence built from different
    code, is an error: the split must be the one the evidence was made on."""
    by_id = {}
    with Path(path).open(encoding="utf8") as fh:
        for line in fh:
            if line.strip():
                item = json.loads(line)
                by_id[item["id"]] = item
    out = {}
    for row in rows:
        item = by_id.get(row["id"])
        if item is None:
            raise ValueError(f"no evidence for row {row['id']}")
        if item["code_sha1"] != code_sha1(row["code"]):
            raise ValueError(f"evidence for {row['id']} was built from different code")
        out[row["id"]] = item["evidence"]
    return out
