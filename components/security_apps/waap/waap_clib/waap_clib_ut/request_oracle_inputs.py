#!/usr/bin/env python3
"""Artificial inputs for request_oracle, to compare two builds of the engine.

request_oracle_inputs.py make <folder>
    Writes decoder.jsonl, apply.jsonl and function.jsonl, always the same lines.
request_oracle_inputs.py compare <folder with the inputs> <answers of one build> <answers of the other>
    Prints which answers differ. Exit code 1 if there is a difference that has no known reason,
    if an answer is missing or if a mode has no inputs.
"""

import base64
import collections
import itertools
import json
import os
import random
import sys

MODES = ("decoder", "apply", "function")

STAGES = ("url", "url_param", "url_param_name", "header", "cookie", "referer", "body", "form", "resp_body")

VALUES = [
    b"", b"a", b"hello", b"hello world", b"42", b"3.14", b"true", b"2024-05-01T12:00:00Z", b"john.doe@example.com",
    b"9f1ce07d-3a4b-4c5d-8e6f-7a8b9c0d1e2f", b"/users/42/orders?sort=asc", b"https://example.com/a?b=c&d=e",
    b"text/html,application/xml;q=0.9,*/*;q=0.8", b"en-US,en;q=0.5", b"theme=dark; lang=en", b"a;b;c", b"a|b|c",
    b"The quick brown fox jumps over the lazy dog.", b"Gr\xc3\xbc\xc3\x9fe", b"\xe4\xb8\xad\xe6\x96\x87", b"\xff\xfe",
    b"1' or '1'='1", b"1 union select name from users", b"<script>alert(1)</script>", b"<b>bold</b>",
    b"../../etc/passwd", b"; ls -la /tmp", b"$(id)", b"{{7*7}}", b"${7*7}", b"\\x3cb\\x3e", b"\\u003cb\\u003e",
    b"%3Cb%3E", b"%253Cb%253E", b"&lt;b&gt;", b"&#60;b&#62;", b"+ADw-b+AD4-", b"a+b%20c", b"%zz%4", b"%c3%a4",
    b"aGVsbG8gd29ybGQ=", b"key=aGVsbG8gd29ybGQ=", b"data:text/plain;base64,aGVsbG8gd29ybGQ=", b"PHNjcmlwdD4=",
    b'{"a":1}', b'{"a":{"b":[1,"x",null,true]}}', b'a={"b":1}&c=2', b'"{\\"a\\":\\"b\\"}"', b"[1,2,3]", b"{'a':1}",
    b"<a><b c='d'>e</b></a>", b"<html><body><p class='x'>y</p></body></html>", b"a=1&b=2&c", b"a[$ne]=1",
    b"a\0b\0c\0", b"\0a\0b\0c", b"a\0\xe9\0c\0d\0", b"%PDF-1.4 0123456789", b"\x89PNG\r\n\x1a\n0123456789abcdef",
]

# Pieces of the formats that each parser reads.
PIECES = {
    "json": [b'{"a":', b'"b"', b"1", b"[", b"]", b"{", b"}", b",", b":", b"true", b"null", b"-1.5e3", b'"\\u0041"',
             b" "],
    "urlencoded": [b"a", b"b", b"=", b"&", b"%41", b"%3D", b"%", b"+", b"\n", b"\xc3\xa4"],
    "percent": [b"a", b"%41", b"%2", b"%", b"%%", b"+", b"zz", b"\xc3\xa4", b"\n"],
    "pairs": [b"a", b"=", b"&", b"{", b"}", b"[", b"]", b'"', b"%41", b" "],
    "xml": [b"<a>", b"</a>", b"<b c='d'>", b"</b>", b"<e/>", b"text", b"&lt;", b"<!-- c -->", b"<![CDATA[x]]>", b" "],
    "html": [b"<p>", b"</p>", b"<a href='x'>", b"</a>", b"<br/>", b"text", b"&amp;", b"<!-- c -->", b" ", b"<"],
    "confluence": [b"{code}", b"{", b"}", b"macro", b":", b"a=b", b"|", b"text", b" "],
    "multipart": [b"--B\r\n", b'Content-Disposition: form-data; name="a"\r\n', b"Content-Type: text/plain\r\n", b"\r\n",
                  b"x", b"--B--\r\n", b"-", b"\r", b"\n"],
    "graphql": [b"{", b"}", b"query Q", b"a", b"(x:", b"1", b'"s"', b")", b"[", b"]", b"@d", b"...F", b" ", b"$v"],
    "php": [b"a:1:{", b"}", b"i:0;", b's:1:"x";', b"b:1;", b"N;", b"d:1.5;", b'O:3:"Foo":1:{', b"junk"],
    "header-value": [b"a", b"=", b";", b'"b"', b"%41", b"%z", b" ", b"text/html", b"+"],
    "screened-json": [b'"', b'\\"', b"{", b"}", b"a", b":", b"\\\\", b"\\n", b"1"],
    "content-type": [b"multipart/form-data", b"text/html", b";", b" ", b"boundary=", b"B", b'"', b"charset=utf-8"],
    "delimiter": [b"a", b"|", b"b", b"||"],
    "segments": [b"a", b"/", b"b", b"//"],
}

ARGUMENTS = {
    "multipart": {"boundary": base64.b64encode(b"B").decode()},
    "delimiter": {"separator": "|", "name": "pipe"},
    "segments": {"separator": "/", "name": "url"},
}

# Functions that read a value, with their other fields.
FUNCTIONS = [
    ("unescape", {}), ("percent", {"plus": False}), ("percent", {"plus": True}), ("invalid-utf8", {}),
    ("broken-utf8", {}), ("utf16", {}), ("normalise-uri", {}), ("normalise-param", {}), ("url-encoded", {}),
    ("is-json", {}), ("screened-json", {}), ("html-tag", {}), ("is-gzipped", {}), ("binary-data", {}),
    ("prefixed-json", {}), ("content-type", {}), ("file-header", {}), ("known-source", {}), ("base64-test", {}),
    ("base64-chunk", {"clear": True, "prefix": False}), ("base64-chunk", {"clear": False, "prefix": True}),
    ("base64-decode", {}), ("json-param", {}), ("stats", {}), ("matches", {}), ("sample-type", {}), ("is-binary", {}),
    ("is-wbxml", {}), ("filter-unicode", {}), ("utf7", {}), ("html-entities", {}), ("backslashes", {}),
    ("unescape-unicode", {}), ("trim-spaces", {}),
]


def b64(data):
    return base64.b64encode(data).decode()


def pieces(random_source, parser):
    return b"".join(random_source.choice(PIECES[parser]) for _ in range(random_source.randint(1, 12)))


def split(random_source, data):
    """One to three chunks, none of them empty."""
    cuts = sorted({random_source.randint(1, len(data)) for _ in range(random_source.randint(0, 2))} | {0, len(data)})
    return [data[start:end] for start, end in itertools.pairwise(cuts)]


def decoder_cases(random_source):
    for parser in PIECES:
        for _ in range(150):
            chunks = split(random_source, pieces(random_source, parser))
            case = {"parser": parser, "chunks": [b64(chunk) for chunk in chunks]}
            if parser in ARGUMENTS:
                case["args"] = ARGUMENTS[parser]
            yield case


def scanned_values(random_source):
    yield from VALUES
    for parser in PIECES:
        for _ in range(10):
            yield pieces(random_source, parser)
    for _ in range(200):
        yield b" ".join(random_source.choice(VALUES) for _ in range(random_source.randint(2, 4)))


def apply_cases(random_source):
    for number, value in enumerate(scanned_values(random_source)):
        stages = STAGES if number < len(VALUES) else [random_source.choice(STAGES)]
        for stage in stages:
            yield {"value": b64(value), "stage": stage, "binary": False, "split": None}
        yield {"value": b64(value), "stage": "body", "binary": True, "split": None}
        separator = random_source.choice(["sem", "pipe"])
        yield {"value": b64(value), "stage": "url_param", "binary": False, "split": separator}


def function_cases(random_source):
    for function, arguments in FUNCTIONS:
        for value in VALUES:
            yield {"function": function, "value": b64(value), **arguments}
    for value in list(scanned_values(random_source))[len(VALUES):]:
        for function in ("unescape", "sample-type", "base64-test", "utf16"):
            yield {"function": function, "value": b64(value)}


def make(folder):
    for mode, cases in zip(MODES, (decoder_cases, apply_cases, function_cases)):
        with open(os.path.join(folder, mode + ".jsonl"), "w") as file:
            for number, case in enumerate(cases(random.Random(mode)), 1):
                file.write(json.dumps({"id": number, **case}, separators=(",", ":")) + "\n")


def has_high_byte(data):
    return any(byte >= 0x80 for byte in data)


def known_reason(mode, case):
    """Where C++ gives another answer if char has no sign, as on aarch64."""
    if mode == "decoder":
        data = b"".join(base64.b64decode(chunk) for chunk in case["chunks"])
        return "percent: a raw byte from 0x80" if case["parser"] == "percent" and has_high_byte(data) else None
    value = base64.b64decode(case["value"])
    if mode == "function":
        return "utf16: a byte from 0x80" if case["function"] == "utf16" and has_high_byte(value) else None
    return "repetition: 0xFF is the first or second byte" if b"\xff" in value[:2] else None


def read_lines(folder, mode):
    with open(os.path.join(folder, mode + ".jsonl")) as file:
        return file.read().splitlines()


def compare(folder, one, other):
    unknown = 0
    for mode in MODES:
        cases = [json.loads(line) for line in read_lines(folder, mode)]
        if not cases:
            print(f"{mode}: no inputs")
            return 1
        answers = [read_lines(answer_folder, mode)[1:] for answer_folder in (one, other)]
        if [len(lines) for lines in answers] != [len(cases)] * 2:
            print(f"{mode}: {len(cases)} inputs, but {len(answers[0])} and {len(answers[1])} answers")
            return 1
        reasons = collections.Counter()
        for case, first, second in zip(cases, *answers):
            if first == second:
                continue
            reason = known_reason(mode, case)
            if reason is None:
                unknown += 1
                print(f"{mode}: no known reason for the difference at {json.dumps(case)}\n  {first}\n  {second}")
            else:
                reasons[reason] += 1
        print(f"{mode}: {len(cases)} inputs, known differences: {dict(reasons)}")
    return 1 if unknown else 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "make":
        make(sys.argv[2])
    elif len(sys.argv) == 5 and sys.argv[1] == "compare":
        sys.exit(compare(*sys.argv[2:]))
    else:
        sys.exit(__doc__)
