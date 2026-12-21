#!/usr/bin/env python3
"""Farwatch -- Master tier: Rule Tune. Flask app serving 10 detection-
rule-writing tasks. Each submitted regex is scored against a hidden
test set (never shown to the player) -- it must match every malicious
line and zero benign lines to pass. Matching is sandboxed: pattern
length is capped and each match attempt is time-boxed (SIGALRM) so a
catastrophic-backtracking submission can't hang the process; re.search
itself is safe from code execution regardless (it's not eval())."""
import os
import sys

import regex  # third-party `regex` package -- unlike stdlib re, it supports
               # a real per-call timeout, and it's thread-safe (no signals),
               # which matters because Flask's dev server does not guarantee
               # requests run on the main thread.
from flask import Flask, jsonify, render_template, request

sys.path.insert(0, "/opt")
from generate_flags import flag_for  # noqa: E402

import scenario  # noqa: E402

CTF_SECRET = os.environ.get("CTF_SECRET")
if not CTF_SECRET:
    print("CTF_SECRET must be set", file=sys.stderr)
    sys.exit(1)


def flag(n: int) -> str:
    return flag_for(n, CTF_SECRET)


app = Flask(__name__)

MAX_PATTERN_LEN = 300
MATCH_TIMEOUT_SECONDS = 2.0


def score_rule(pattern: str, n: int):
    if len(pattern) > MAX_PATTERN_LEN:
        return False, "pattern too long"
    try:
        compiled = regex.compile(pattern)
    except regex.error as e:
        return False, f"invalid regex: {e}"

    lines = scenario.HIDDEN_LINES[n]
    truth = scenario.HIDDEN_TRUTH[n]

    try:
        matched = [bool(compiled.search(line, timeout=MATCH_TIMEOUT_SECONDS)) for line in lines]
    except TimeoutError:
        return False, "pattern took too long to evaluate -- simplify it"

    if matched == list(truth):
        return True, "exact match against the hidden test set"
    false_pos = sum(1 for m, t in zip(matched, truth) if m and not t)
    false_neg = sum(1 for m, t in zip(matched, truth) if not m and t)
    return False, f"{false_pos} false positive(s), {false_neg} false negative(s) on the hidden test set"


@app.route("/")
def index():
    return render_template("index.html", questions=scenario.QUESTIONS)


@app.route("/sample/<int:n>")
def sample(n):
    if n not in scenario.SAMPLES:
        return jsonify({"error": "no such task"}), 404
    return jsonify({"lines": scenario.SAMPLES[n]})


@app.route("/rule/<int:n>", methods=["POST"])
def submit_rule(n):
    if n not in scenario.QUESTIONS:
        return jsonify({"error": "no such task"}), 404
    pattern = request.form.get("pattern", "")
    ok, detail = score_rule(pattern, n)
    if ok:
        return jsonify({"correct": True, "flag": flag(n), "detail": detail})
    return jsonify({"correct": False, "detail": detail})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
