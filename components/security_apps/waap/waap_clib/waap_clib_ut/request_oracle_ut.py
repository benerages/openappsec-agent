#!/usr/bin/env python3
"""Tests of request_oracle. Usage: request_oracle_ut.py <path of request_oracle> [<folder with waap.data>]"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

ORACLE = sys.argv.pop(1)
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "resources")
if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
    DATA = sys.argv.pop(1)

ATTACK = b"1' union select password from users-- "


def b64(data):
    return base64.b64encode(data).decode()


def plain(value):
    """Decodes the base64 texts in a list or a single value."""
    if isinstance(value, list):
        return [plain(item) for item in value]
    return base64.b64decode(value, validate=True) if isinstance(value, str) else value


def execute(mode, lines, *options, data=DATA):
    lines = [line if isinstance(line, str) else json.dumps(line) for line in lines]
    return subprocess.run([ORACLE, "--data", data, "--mode", mode, *options],
                          input="".join(line + "\n" for line in lines).encode(), capture_output=True)


class OracleTest(unittest.TestCase):
    maxDiff = None

    def answers(self, mode, lines, *options):
        """The answers without the header line."""
        result = execute(mode, lines, *options)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        return [json.loads(line) for line in result.stdout.splitlines()][1:]

    def assert_refused(self, mode, line, good):
        """The run ends at this line, the answers before it are printed."""
        result = execute(mode, [good, line, good])
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(result.stdout.splitlines()), 2)
        self.assertIn(b"line 2: ", result.stderr)


def decoder(parser, *chunks, id=1, **args):
    case = {"id": id, "parser": parser, "chunks": [b64(chunk) for chunk in chunks]}
    if args:
        case["args"] = args
    return case


class Decoder(OracleTest):
    def decode(self, parser, *chunks, error=False, **args):
        answer, = self.answers("decoder", [decoder(parser, *chunks, **args)])
        self.assertEqual(sorted(answer), ["error", "fields", "id"])
        self.assertEqual(answer["error"], error)
        return [tuple(plain(field)) for field in answer["fields"]]

    def test_the_output_has_the_documented_format(self):
        result = execute("decoder", [decoder("json", b'{"a":', b'"1"}', id=7)])
        header, answer = result.stdout.split(b"\n", 1)
        self.assertEqual(answer, b'{"id":7,"fields":[["YQ==","MQ=="]],"error":false}\n')
        header = json.loads(header)
        self.assertEqual({name: header[name] for name in ("tool", "format", "agent", "state", "isolate")},
                         {"tool": "request_oracle", "format": 1, "agent": "v1.1.38-8", "state": "fresh",
                          "isolate": "fork"})
        self.assertRegex(header["waap_data"], "^[0-9a-f]{64}$")
        self.assertRegex(header["pcre2"], r"^10\.")
        self.assertIn(header["arch"], ("x86_64", "aarch64"))
        self.assertEqual(header["char_signed"], header["arch"] == "x86_64")

    def test_multipart(self):
        body = b'--B\r\nContent-Disposition: form-data; name="a"\r\n\r\nx\r\n--B--\r\n'
        self.assertEqual(self.decode("multipart", body, boundary=b64(b"B")), [(b"a", b"x")])
        self.assertEqual(self.decode("multipart", body[:30], body[30:], boundary=b64(b"B")), [(b"a", b"x")])
        self.assertEqual(self.decode("multipart", body, boundary=b64(b"C"), error=True), [])

    def test_the_options_of_urlencoded(self):
        text = b"a=1+2%41&b=3;c=4"
        self.assertEqual(self.decode("urlencoded", text), [(b"a", b"1 2A"), (b"b", b"3;c=4")])
        self.assertEqual(self.decode("urlencoded", text, plus=False), [(b"a", b"1+2A"), (b"b", b"3;c=4")])
        self.assertEqual(self.decode("urlencoded", text, percent=False), [(b"a", b"1 2%41"), (b"b", b"3;c=4")])
        self.assertEqual(self.decode("urlencoded", text, separator=";"), [(b"a", b"1 2A&b=3"), (b"c", b"4")])

    def test_each_parser_reports_its_fields(self):
        png = b"\x89PNG\r\n\x1a\n" + bytes(60) + b"IEND\xaeB`\x82"
        for name, text, args, expected in (
            ("json", b'{"a":[1,true]}', {}, [(b"a", b"1"), (b"a", b"true")]),
            ("pairs", b"a=1&b=2", {}, [(b"a", b"1"), (b"b", b"2")]),
            ("pairs", b"a=%41+x", {"percent": True, "plus": True}, [(b"a", b"A x")]),
            ("percent", b"%41b", {}, [(b"", b"Ab")]),
            ("xml", b"<a>x</a>", {}, [(b"a", b"x")]),
            ("header-value", b"form-data; name=a", {}, [(b"form-data", b""), (b"name", b"a")]),
            ("content-type", b"multipart/form-data; boundary=B", {}, [(b"type", b"multipart/form-data"),
                                                                      (b"boundary", b"B")]),
            ("raw", b"x", {"key": b64(b"body")}, [(b"body", b"x")]),
            ("graphql", b"{a(b:1)}", {}, None),
            ("php", b's:1:"x";', {}, None),
            ("html", b"<html><body>x</body></html>", {}, None),
            ("confluence", b"{a:b=c|d=e}", {}, None),
            ("pdf", b"%PDF-1.4 ...%%EOF", {}, None),
            ("binary", b"abcdefgh\0\1\2ijklmnop", {}, None),
            ("file", png, {"type": "png"}, None),
            ("sensor", b'{"sensor_data":"x"}', {"source": "sensor-data"}, None),
            ("screened-json", b'"{\\"a\\":\\"b\\"}"', {}, None),
        ):
            with self.subTest(name):
                fields = self.decode(name, text, **args)
                if expected is not None:
                    self.assertEqual(fields, expected)

    def test_lists_are_split(self):
        self.assertEqual([value for _, value in self.decode("delimiter", b"a|b", separator="|", name="pipe")],
                         [b"a", b"b"])
        self.assertEqual([value for _, value in self.decode("segments", b"/a/b", separator="/", name="url")],
                         [b"a", b"b"])

    def test_gzip(self):
        # "hello", made by gzip
        data = bytes.fromhex("1f8b0800000000000203cb48cdc9c9070086a6103605000000")
        self.assertEqual([value for _, value in self.decode("gzip", data)], [b"hello"])

    def test_a_long_value_is_one_field_in_several_calls(self):
        value = b"0123456789abcdef" * 2500
        answer, = self.answers("decoder", [decoder("urlencoded", b"a=" + value)], "--calls")
        self.assertEqual(plain(answer["fields"]), [[b"a", value]])
        calls = answer["calls"]
        self.assertGreater(len(calls), 1)
        self.assertEqual(calls[0][2] & 3, 1)
        self.assertEqual(calls[-1][2] & 3, 2)
        self.assertEqual(b"".join(plain(call[1]) for call in calls), value)

    def test_an_error_keeps_the_fields_before_it(self):
        self.assertEqual(self.decode("json", b'{"a":1,', b'"b":', error=True), [(b"a", b"1")])

    def test_a_broken_line_ends_the_run(self):
        good = decoder("json", b'{"a":1}')
        for name, line in {
            "no JSON": "x",
            "empty": "",
            "cut off": json.dumps(good)[:-1],
            "no object": "[]",
            "no id": '{"parser":"json","chunks":[]}',
            "negative id": '{"id":-1,"parser":"json","chunks":[]}',
            "two ids": '{"id":1,"id":2,"parser":"json","chunks":[]}',
            "no parser": '{"id":1,"chunks":[]}',
            "unknown parser": decoder("yaml", b"1"),
            "no chunks": '{"id":1,"parser":"json"}',
            "chunk is no string": '{"id":1,"parser":"json","chunks":[1]}',
            "empty chunk": decoder("json", b"1", b"", b"2"),
            "unknown field": '{"id":1,"parser":"json","chunks":[],"chunk":1}',
            "unknown argument": decoder("json", b"1", separator="&"),
            "argument is missing": decoder("multipart", b"1"),
            "long separator": decoder("urlencoded", b"1", separator="&&"),
            "unknown file type": decoder("file", b"1", type="gif"),
            "bad character": '{"id":1,"parser":"json","chunks":["MQ=*"]}',
            "bad length": '{"id":1,"parser":"json","chunks":["MQ="]}',
            "padding inside": '{"id":1,"parser":"json","chunks":["MQ==MQ=="]}',
            "too much padding": '{"id":1,"parser":"json","chunks":["M==="]}',
            "bits after the end": '{"id":1,"parser":"json","chunks":["MR=="]}',
        }.items():
            with self.subTest(name):
                self.assert_refused("decoder", line, good)


class Apply(OracleTest):
    def scan(self, value, stage="url_param", binary=False, split=None):
        answer, = self.answers("apply", [{"id": 1, "value": b64(value), "stage": stage, "binary": binary,
                                          "split": split}])
        self.assertEqual(answer.pop("id"), 1)
        self.assertEqual(answer.pop("regex_errors"), 0)
        return answer

    def test_an_ordinary_value(self):
        self.assertEqual(self.scan(b"1"), {"suspicious": False, "keywords": [], "regexes": [], "patterns": {},
                                           "unescaped": ""})

    def test_a_finding(self):
        answer = self.scan(ATTACK)
        self.assertTrue(answer["suspicious"])
        self.assertIn(b"union", b" ".join(plain(answer["keywords"])))
        self.assertEqual(plain(answer["unescaped"]), ATTACK)
        self.assertTrue(answer["patterns"])
        for lists in (answer["keywords"], answer["regexes"], *answer["patterns"].values()):
            self.assertEqual(plain(lists), sorted(plain(lists)))
        self.assertEqual(list(answer["patterns"]), sorted(answer["patterns"]))

    def test_the_other_arguments_reach_the_engine(self):
        self.assertFalse(self.scan(b"foo")["suspicious"])
        self.assertTrue(self.scan(b"foo", split="sem")["suspicious"])
        url = b"http://a.b/?x=1;y=2"
        self.assertTrue(self.scan(url)["suspicious"])
        self.assertFalse(self.scan(url, stage="header")["suspicious"])
        self.assertFalse(self.scan(ATTACK, stage="resp_body")["suspicious"])
        self.assertNotEqual(self.scan(ATTACK, binary=True), self.scan(ATTACK))

    def test_the_same_value_again_gives_the_same_line(self):
        case = {"id": 1, "value": b64(ATTACK), "stage": "url_param", "binary": False, "split": None}
        other = dict(case, value=b64(b"hello"))
        first, _, second, third = self.answers("apply", [case, other, case, case], "--isolate", "reuse")
        self.assertEqual(first, second)
        self.assertEqual(first, third)

    def test_a_broken_line_ends_the_run(self):
        good = {"id": 1, "value": "", "stage": "body", "binary": False, "split": None}
        for name, change in {
            "unknown field": {"flag": 1}, "bad split": {"split": "comma"}, "bad stage": {"stage": 1},
            "bad flag": {"binary": 0}, "bad value": {"value": None},
        }.items():
            with self.subTest(name):
                self.assert_refused("apply", {**good, **change}, good)


class Function(OracleTest):
    def call(self, function, value=None, **args):
        case = {"id": 1, "function": function, **args}
        if value is not None:
            case["value"] = b64(value)
        answer, = self.answers("function", [case])
        self.assertEqual(sorted(answer), ["id", "result"])
        return answer["result"]

    def test_the_output_has_the_documented_format(self):
        result = execute("function", ['{"id":1,"function":"unescape","value":"JTI1M0NiJTI1M0U="}'])
        self.assertEqual(result.stdout.split(b"\n", 1)[1], b'{"id":1,"result":"PGI+"}\n')

    def test_functions_that_give_bytes(self):
        for function, value, args, expected in (
            ("invalid-utf8", b"%zz", {}, b"%53"),
            ("broken-utf8", b"%2%7", {}, b"%27"),
            ("percent", b"a%41+", {"plus": False}, b"aA+"),
            ("percent", b"a%41+", {"plus": True}, b"aA "),
            ("utf16", b"a\0b\0c\0", {}, b"abc"),
            ("utf16", b"abc", {}, b"abc"),
            ("normalise-uri", b"/users/42?x=1", {}, b"/users/_num"),
            ("normalise-param", b"a.12.b", {}, b"a._num.b"),
            ("filter-unicode", b"a\xc3\xa4o", {}, b"aao"),
            ("utf7", b"a+ADw-b", {}, b"a<b"),
            ("unquote-plus", b"a+%41", {"url": True, "plus": False}, b"a+A"),
            ("html-entities", b"&lt;", {}, b"<"),
            ("backslashes", b"a\\nb", {}, b"a\nb"),
            ("unescape-unicode", b"\\u0041", {}, b"A"),
            ("trim-spaces", b"a  b", {}, b"a b"),
        ):
            with self.subTest(function=function, args=args):
                self.assertEqual(plain(self.call(function, value, **args)), expected)

    def test_functions_that_give_a_number_or_a_flag(self):
        for function, value, expected in (
            ("url-encoded", b"%41", True), ("url-encoded", b"abc", False),
            ("is-json", b"{}", True), ("is-json", b"{a:1}", False),
            ("prefixed-json", b'1-{"a":1}', 2), ("prefixed-json", b"abc", -1),
            ("screened-json", b'"{\\"a\\":\\"b\\"}"', True), ("screened-json", b"{}", False),
            ("html-tag", b"br/", True), ("html-tag", b"b", False),
            ("content-type", b"application/json", 2), ("content-type", b"text/plain", 0),
            ("is-binary", b"%PDF", True), ("is-binary", b"abc", False),
            ("is-wbxml", b"\1\0\0\0", True), ("is-wbxml", b"abc", False),
        ):
            with self.subTest(function=function, value=value):
                self.assertIs(type(self.call(function, value)), type(expected))
                self.assertEqual(self.call(function, value), expected)

    def test_functions_that_give_several_values(self):
        text = b64(b"hello world")
        self.assertEqual(self.call("base64-test", b"key=" + text.encode()),
                         {"variant": "key-value", "key": b64(b"key"), "value": text, "file": 0})
        self.assertEqual(self.call("base64-test", b"/" + text.encode(), offset=1),
                         {"variant": "single", "key": "", "value": text, "file": 0})
        self.assertEqual(self.call("base64-decode", text.encode()), {"text": text, "decoded": 1, "deleted": 0})
        self.assertEqual(self.call("json-param", b'a={"b":1}x'),
                         {"found": True, "key": b64(b"a"), "value": b64(b'{"b":1}x')})
        self.assertEqual(self.call("sample-type", b"https://example.com/a/b/c/"), ["urls"])
        self.assertEqual(self.call("sample-type", b"abc"), ["unknown"])
        self.assertTrue(self.call("stats", b"a=b;c")["semicolon"])

    def test_matches_names_the_patterns_of_each_list(self):
        result = self.call("matches", ATTACK)
        self.assertEqual(sorted(result), ["active", "patterns", "specific", "words"])
        self.assertIn("union", " ".join(result["active"]))
        self.assertIn(b"union", b" ".join(plain(text) for _, text in result["specific"] + result["words"]))
        for matches in (result["specific"], result["words"], result["patterns"]):
            key = [(name, plain(text)) for name, text in matches]
            self.assertEqual(key, sorted(key))

    def test_score(self):
        def score(*keywords, pool="base_scores"):
            return self.call("score", keywords=[b64(keyword) for keyword in keywords], pool=pool)

        self.assertEqual(score(), {"score": 1, "parts": [], "coefs": [], "pairs": []})
        result = score(b"select", b"union")
        self.assertEqual(result["parts"], [1, 10, 10])
        self.assertAlmostEqual(result["score"], 5.1008064516129039, places=12)
        self.assertEqual(plain(result["pairs"]), [b"select union"])
        self.assertEqual(score(b"select", b"union", pool="headers_scores"), result)

    def test_stage2_keeps_its_state_between_the_events_of_a_line(self):
        def event(score=0, *keywords, **more):
            return {"source": b64(b"192.0.2.1"), "agent": b64(b"agent"), "uri": b64(b"/"), "param": b64(b"q"),
                    "location": "url_param", "keywords": [b64(keyword) for keyword in keywords], "score": score, **more}

        first, second = self.call("stage2", events=[event(), event()])
        self.assertEqual(sorted(first), ["absolute", "class", "final", "fp_factor", "mean", "reputation", "variance"])
        self.assertAlmostEqual(first["mean"], 40.021970029970028, places=12)
        self.assertAlmostEqual(second["mean"], 40.043896207584829, places=12)

        self.assertEqual(self.call("stage2", events=[event(repeat=2)]), [second])

        attack, = self.call("stage2", events=[event(5.0, b"a", b"b")])
        self.assertAlmostEqual(attack["final"], 7.5557664000000013, places=12)
        self.assertAlmostEqual(attack["reputation"], 1.58, places=12)

    def test_a_broken_line_ends_the_run(self):
        good = {"id": 1, "function": "unescape", "value": ""}
        for name, line in {
            "unknown function": {**good, "function": "reverse"},
            "unknown field": {**good, "plus": True},
            "no value": {"id": 1, "function": "unescape"},
            "wrong type": {**good, "value": 1},
            "argument is missing": {**good, "function": "percent"},
            "offset is too large": {**good, "function": "base64-test", "offset": 1},
            "no repetition": {"id": 1, "function": "stage2", "events": [
                {"source": "", "agent": "", "uri": "", "param": "", "location": "url", "keywords": [], "score": 0,
                 "repeat": 0}]},
        }.items():
            with self.subTest(name):
                self.assert_refused("function", line, good)


class Isolation(OracleTest):
    LINES = [decoder("json", b'{"a":%d}' % id, id=id) for id in range(1, 6)]

    def test_a_line_that_ends_the_process_is_an_error(self):
        good = self.answers("decoder", self.LINES)
        for isolate in ("fork", "reuse"):
            for option, options, error in (
                ("--test-abort", [], "signal: 6"), ("--test-hang", ["--timeout", "1"], "timeout"),
            ):
                with self.subTest(isolate=isolate, option=option):
                    answers = self.answers("decoder", self.LINES, "--isolate", isolate, option, "2", *options)
                    self.assertEqual(answers[1], {"id": 2, "error": error})
                    self.assertEqual(answers[:1] + answers[2:], good[:1] + good[2:])

    def test_both_ways_give_the_same_lines(self):
        lines = [{"id": id, "value": b64(value), "stage": stage, "binary": False, "split": None}
                 for id, (value, stage) in enumerate((value, stage) for value in (b"hello", ATTACK, b"a=b;c", b"")
                                                     for stage in ("url", "url_param", "header", "body"))]
        forward = self.answers("apply", lines, "--isolate", "fork")
        self.assertEqual(self.answers("apply", lines, "--isolate", "reuse"), forward)
        self.assertEqual(self.answers("apply", lines[::-1], "--isolate", "reuse")[::-1], forward)


HOST = (b"Host", b"example.com")


def request(uri=b"/", *headers, body=(), id=1, method=b"GET", **more):
    chunks = [body] if isinstance(body, bytes) else body
    return {"id": id, "method": b64(method), "uri": b64(uri),
            "headers": [[b64(name), b64(value)] for name, value in (HOST, *headers)],
            "chunks": [b64(chunk) for chunk in chunks], **more}


FORM = (b"Content-Type", b"application/x-www-form-urlencoded")
JSON = (b"Content-Type", b"application/json")
# the same as ATTACK
ENCODED_ATTACK = b"1%27%20union%20select%20password%20from%20users--%20"

FIELDS = ["best", "blocked_at", "error", "id", "limits", "notes", "regex_errors", "stage2", "values", "verdict"]
LEVELS = ("critical", "high", "medium")


def all_levels(value):
    return {level: value for level in LEVELS}


class RequestTest(OracleTest):
    def ask(self, *arguments, options=(), **more):
        answer, = self.answers("request", [request(*arguments, **more)], *options)
        return answer

    @staticmethod
    def places(answer):
        return [(value["stage"], value["location"], plain(value["name"])) for value in answer["values"]]

    @staticmethod
    def value_of(answer, location, name):
        return [value for value in answer["values"] if (value["location"], plain(value["name"])) == (location, name)]


class Request(RequestTest):
    def test_the_output_has_the_documented_format(self):
        result = execute("request", [request(b"/?q=1")])
        header, line = result.stdout.splitlines()
        self.assertEqual(json.loads(header)["isolate"], "fork")
        answer = json.loads(line)
        self.assertEqual(sorted(answer), FIELDS)
        self.assertEqual(answer["best"], {"head": None, "body": None})
        self.assertEqual(answer["limits"], {"head": "inspect", "body": "inspect", "which": None})
        self.assertEqual((answer["verdict"], answer["blocked_at"]), (all_levels("pass"), all_levels(None)))
        self.assertEqual((answer["regex_errors"], answer["error"]), (0, None))
        for stage in ("head", "end"):
            self.assertEqual(sorted(answer["stage2"][stage]),
                             ["final", "fp_factor", "mean", "reputation", "threat", "variance"])
        value, = self.value_of(answer, "url_param", b"q")
        self.assertEqual(value, {
            "stage": "head", "rescan": False, "kind": "scanned", "location": "url_param", "name": b64(b"q"),
            "depth": 0, "binary": False, "split": None, "flags": None, "value": b64(b"1"), "skipped": False,
            "scans": [{"of": "value", "input": b64(b"1"), "suspicious": False, "keywords": [], "regexes": [],
                       "patterns": {}, "unescaped": "", "scored": None}]})

    def test_the_order_of_the_values(self):
        answer = self.ask(b"/a?q=1", (b"X-Note", b"b"), (b"Cookie", b"c=2"), (b"If-Match", b"a"), FORM, body=b"d=3&e=4",
                          method=b"POST")
        places = self.places(answer)
        self.assertEqual(places[0], ("head", "url", b""))
        self.assertEqual(places[1], ("head", "url_param", b"q"))
        self.assertEqual(places[-2:], [("body", "body", b"d"), ("body", "body", b"e")])
        headers = [name for _, location, name in places if location == "header"]
        self.assertEqual(headers, sorted(headers))
        self.assertIn(b"x-note", headers)
        self.assertIn(("head", "cookie", b"c"), places)
        self.assertEqual(answer["verdict"], all_levels("pass"))

    def test_a_finding_in_a_parameter(self):
        answer = self.ask(b"/?q=" + ENCODED_ATTACK)
        value, = self.value_of(answer, "url_param", b"q")
        scored = value["scans"][-1]["scored"]
        self.assertEqual((scored["ignored"], scored["reported"], scored["accepted"]), (False, True, True))
        self.assertEqual(sorted(scored), sorted(["keywords", "filtered", "after_filter", "pairs", "parts", "coefs",
                                                 "score", "score_unfiltered", "ignored", "reported", "accepted"]))
        best = answer["best"]["head"]
        self.assertEqual(answer["values"][best["origin"]], value)
        self.assertEqual((best["location"], plain(best["param"]), plain(best["sample"])), ("url_param", b"q", ATTACK))
        for name in ("score", "keywords", "filtered", "after_filter", "pairs", "parts"):
            self.assertEqual(best[name], scored[name])
        self.assertIn("SQL Injection", best["attack_types"])
        self.assertEqual(plain(best["keywords"]), sorted(plain(best["keywords"])))
        self.assertEqual(answer["stage2"]["head"]["threat"], 4)
        self.assertIsNone(answer["stage2"]["end"])
        self.assertIsNone(answer["best"]["body"])
        self.assertIsNone(answer["limits"]["body"])
        self.assertEqual((answer["verdict"], answer["blocked_at"]), (all_levels("block"), all_levels("head")))
        self.assertTrue(any(note.startswith(b"sv:url_param/q") for note in plain(answer["notes"])))

    def test_the_first_of_two_equal_findings_is_the_best(self):
        answer = self.ask(b"/?a=" + ENCODED_ATTACK + b"&b=" + ENCODED_ATTACK)
        self.assertEqual(plain(answer["best"]["head"]["param"]), b"a")
        second, = self.value_of(answer, "url_param", b"b")
        self.assertEqual((second["scans"][-1]["scored"]["reported"], second["scans"][-1]["scored"]["accepted"]),
                         (True, False))

    def test_a_finding_in_the_body_only(self):
        answer = self.ask(b"/", FORM, method=b"POST", body=[b"a=1&b=" + ENCODED_ATTACK[:20], ENCODED_ATTACK[20:]])
        self.assertIsNone(answer["best"]["head"])
        self.assertEqual(plain(answer["best"]["body"]["param"]), b"b")
        self.assertEqual((answer["verdict"], answer["blocked_at"]), (all_levels("block"), all_levels("end")))
        self.assertEqual(answer["stage2"]["head"]["threat"], 0)
        self.assertEqual(answer["stage2"]["end"]["threat"], 4)

    def test_a_weak_finding_does_not_block_at_each_level(self):
        # Reaches different levels. The thresholds of the final score are 6, 3 and 1.
        seen = set()
        for word in (b"select", b"union", b"select union", b"/etc/passwd", b"<b", b"; id"):
            answer = self.ask(b"/", JSON, method=b"POST",
                              body=json.dumps({"a": word.decode()}).encode())
            final = answer["stage2"]["end"]["final"]
            expected = {level: "block" if final >= limit else "pass" for level, limit in zip(LEVELS, (6, 3, 1))}
            self.assertEqual(answer["verdict"], expected)
            seen.add(tuple(expected.values()))
        self.assertGreater(len(seen), 1)

    def test_cookies(self):
        answer = self.ask(b"/", (b"Cookie", b"my_ga=1; theme=\"dark\""))
        skipped, = self.value_of(answer, "cookie", b"my_ga")
        self.assertEqual((skipped["kind"], skipped["scans"]), ("cookie-skipped", []))
        quoted, = self.value_of(answer, "cookie", b"theme")
        self.assertEqual(plain(quoted["value"]), b'"dark"')
        self.assertEqual(plain(quoted["scans"][-1]["input"]), b"dark")

    def test_the_name_is_scanned_before_the_value(self):
        answer = self.ask(b"/?%3Cscript%3E=1")
        value, = self.value_of(answer, "url_param", b"<script>")
        self.assertEqual([(scan["of"], plain(scan["input"])) for scan in value["scans"]],
                         [("name", b"<script>"), ("value", b"1")])
        self.assertTrue(value["scans"][0]["suspicious"])
        self.assertIsNotNone(value["scans"][0]["scored"])

    def test_the_score_of_a_value_has_the_keywords_of_the_name(self):
        answer = self.ask(b"/?%3Cscript%3E=%3Csvg/onload=alert(1)%3E")
        value, = self.value_of(answer, "url_param", b"<script>")
        name, content = value["scans"]
        only_name = set(name["keywords"]) - set(content["keywords"])
        self.assertTrue(only_name)
        self.assertLessEqual(only_name, set(content["scored"]["keywords"]))

    def test_only_the_last_of_repeated_headers(self):
        answer = self.ask(b"/", (b"X-Note", b"first"), (b"x-note", b"second"))
        value, = self.value_of(answer, "header", b"x-note")
        self.assertEqual(plain(value["value"]), b"second")

    def test_a_token_without_a_signature(self):
        token = b64(b'{"alg":"none"}').rstrip("=").encode()
        answer = self.ask(b"/", (b"Authorization", b"Bearer " + token + b".e30."))
        best = answer["best"]["head"]
        self.assertEqual((best["origin"], best["score"], plain(best["keywords"])), ("jwt", 9, [b"alg:none"]))
        self.assertEqual((best["location"], plain(best["param"])), ("header", b"authorization"))
        self.assertEqual(best["attack_types"], ["JWT"])

    def test_the_segments_of_the_path_are_scanned_again(self):
        answer = self.ask(b"/a/x%20union%20select/b")
        rescan = [value for value in answer["values"] if value["rescan"]]
        self.assertTrue(rescan)
        self.assertEqual(plain([value["value"] for value in rescan]), [b"a", b"x union select", b"b"])
        self.assertEqual({value["location"] for value in rescan}, {"url"})
        self.assertFalse(answer["values"][answer["best"]["head"]["origin"]]["rescan"])

    def test_an_external_entity_is_a_fixed_finding(self):
        body = b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY b SYSTEM "file:///c">]><a>&b;</a>'
        answer = self.ask(b"/", (b"Content-Type", b"application/xml"), body=body, method=b"POST")
        fixed = [value for value in answer["values"] if value["kind"] == "fixed"]
        self.assertTrue(fixed)
        scan, = fixed[0]["scans"]
        self.assertEqual((scan["of"], scan["suspicious"], plain(scan["keywords"])), ("value", True, [b"xml_entity"]))
        self.assertEqual((scan["scored"]["score"], scan["scored"]["accepted"]), (10, True))
        self.assertEqual(answer["best"]["body"]["attack_types"], ["XML External Entity"])
        self.assertEqual(answer["values"][answer["best"]["body"]["origin"]], fixed[0])

    def test_the_parts_of_a_list(self):
        answer = self.ask(b"/?q=a%3Bb%3Bc")
        parts = self.value_of(answer, "url_param", b"q.sem")
        self.assertEqual([(value["split"], value["depth"], plain(value["value"])) for value in parts],
                         [(None, 1, b"a"), ("sem", 1, b"b"), ("sem", 1, b"c")])

    def test_the_source_can_be_given(self):
        self.assertEqual(self.ask(b"/?q=1", source="2001:db8::1", source_identifier="198.51.100.7"),
                         self.ask(b"/?q=1"))

    def test_limits(self):
        long = self.ask(b"/" + b"a" * 32768)
        self.assertEqual((long["limits"]["head"], long["limits"]["body"]), ("drop", None))
        self.assertTrue(long["limits"]["which"])
        self.assertEqual((long["verdict"], long["blocked_at"]), (all_levels("block"), all_levels("head")))
        self.assertEqual(long["stage2"], {"head": None, "end": None})
        self.assertEqual(self.ask(b"/" + b"a" * 32767)["limits"]["head"], "inspect")

        method = self.ask(b"/", method=b"BREW")
        self.assertEqual(method["limits"]["head"], "drop")
        self.assertNotEqual(method["limits"]["which"], long["limits"]["which"])

        # a limit that is found with a part of the body, or only at its end
        for size, stage in ((70000, "body"), (1, "end")):
            deep = b'{"a":' * 45 + b'"' + b"x" * size + b'"' + b"}" * 45
            body = self.ask(b"/", JSON, method=b"POST", body=[deep[:40000], deep[40000:]] if size > 1 else deep)
            self.assertEqual((body["limits"]["head"], body["limits"]["body"]), ("inspect", "drop"))
            self.assertEqual((body["verdict"], body["blocked_at"]), (all_levels("block"), all_levels(stage)))

    def test_a_nul_ends_the_uri_and_the_method(self):
        good = self.ask(b"/?q=1")
        for cut in (self.ask(b"/?q=1\0&r=2"), self.ask(b"/?q=1", method=b"GET\0x")):
            self.assertIs(cut.pop("cut_at_nul"), True)
            self.assertEqual(cut, good)

    def test_errors_in_the_check_of_clean_headers_are_counted(self):
        value = b", ".join(b"192.0.2.%d" % i for i in range(20)) + b"!"
        answer = self.ask(b"/", (b"X-Forwarded-For", value))
        self.assertGreater(answer["header_errors"], 0)
        self.assertEqual(answer["regex_errors"], 0)
        self.assertNotIn("other_regex_errors", answer)

    def test_the_short_form(self):
        lines = [request(b"/?q=" + ENCODED_ATTACK, id=1),
                 request(b"/?q=1", id=2), request(b"/?q=2", id=3), request(b"/?q=1", id=4)]
        full = self.answers("request", lines)
        short = self.answers("request", lines, "--detail", "short")
        self.assertEqual(sorted(short[0]), ["best", "blocked_at", "error", "id", "regex_errors", "stage2", "values",
                                            "values_hash", "verdict"])
        for one, other in zip(short, full):
            self.assertEqual(one["values"], len(other["values"]))
            for name in ("stage2", "verdict", "blocked_at", "regex_errors", "error"):
                self.assertEqual(one[name], other[name])
        self.assertEqual(short[0]["best"]["head"],
                         {name: full[0]["best"]["head"][name] for name in ("location", "param", "score", "keywords")})
        self.assertIsNone(short[1]["best"]["head"])
        hashes = [line["values_hash"] for line in short]
        self.assertRegex(hashes[0], "^[0-9a-f]{64}$")
        self.assertEqual(hashes[1], hashes[3])
        self.assertEqual(len(set(hashes)), 3)

    def test_the_hash_is_that_of_the_documented_text(self):
        line = request(b"/?q=" + ENCODED_ATTACK)
        full, = self.answers("request", [line])
        short, = self.answers("request", [line], "--detail", "short")
        for value in full["values"]:
            del value["flags"]
            for scan in value["scans"]:
                for name in ("parts", "coefs", "score", "score_unfiltered"):
                    (scan["scored"] or {}).pop(name, None)
        text = json.dumps(full["values"], separators=(",", ":")).encode()
        self.assertEqual(short["values_hash"], hashlib.sha256(text).hexdigest())

    def test_a_broken_line_ends_the_run(self):
        good = request()
        for name, change in {
            "empty chunk": {"chunks": [b64(b"a=1"), ""]}, "chunk is no string": {"chunks": [1]},
            "unknown field": {"body": ""}, "source is no address": {"source": "example"},
            "source is no text": {"source": 1}, "empty source identifier": {"source_identifier": ""},
            "header without value": {"headers": [[b64(b"a")]]}, "header is no list": {"headers": [b64(b"a")]},
            "headers are no list": {"headers": {}}, "header is no base64": {"headers": [["!", ""]]},
        }.items():
            with self.subTest(name):
                self.assert_refused("request", {**good, **change}, good)
        for name in ("method", "uri", "headers", "chunks"):
            with self.subTest("no " + name):
                self.assert_refused("request", {key: value for key, value in good.items() if key != name}, good)


class RequestIsolation(OracleTest):
    ATTACK = b"/?q=" + ENCODED_ATTACK
    LINES = [request(uri, id=id, body=body) for id, (uri, body) in enumerate((
        (b"/?q=1", ()), (ATTACK, ()), (b"/?q=1", ()), (b"/a?q=select", ()), (b"/", b"q=select"), (ATTACK, ()),
        (b"/?q=1", ()), (b"/a?q=select", ()), (b"/?q=a;b", b'{"a":["b","../../c"]}'), (b"/a?q=select", ()),
    ), 1)]

    def test_the_other_lines_do_not_change_an_answer(self):
        for isolate in ("fork", "reuse"):
            with self.subTest(isolate):
                answers = self.answers("request", self.LINES, "--isolate", isolate)
                for answer in answers:
                    del answer["id"]
                self.assertEqual(answers[0], answers[2])
                self.assertEqual(answers[0], answers[6])
                self.assertEqual(answers[1], answers[5])
                self.assertEqual(answers[3], answers[7])
                self.assertEqual(answers[3], answers[9])

    def test_both_ways_give_the_same_bytes(self):
        def output(lines, isolate, detail):
            result = execute("request", lines, "--isolate", isolate, "--detail", detail)
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            return result.stdout.splitlines()[1:]

        # enough for a new state in between: after 1000 requests
        lines = [dict(line, id=id) for id, line in enumerate(self.LINES * 105)]
        for detail in ("full", "short"):
            expected = output(lines[:10], "fork", "full") if detail == "full" else output(lines, "fork", detail)
            self.assertEqual(output(lines, "reuse", detail)[:len(expected)], expected)
            self.assertEqual(output(lines[::-1], "reuse", detail)[::-1][:len(expected)], expected)

    def test_a_line_that_ends_the_process_is_an_error(self):
        good = self.answers("request", self.LINES)
        for isolate in ("fork", "reuse"):
            for option, options, error in (
                ("--test-abort", [], "signal: 6"), ("--test-hang", ["--timeout", "1"], "timeout"),
            ):
                with self.subTest(isolate=isolate, option=option):
                    answers = self.answers("request", self.LINES, "--isolate", isolate, option, "2", *options)
                    self.assertEqual(answers[1], {"id": 2, "error": error})
                    self.assertEqual(answers[:1] + answers[2:], good[:1] + good[2:])

    def test_shards(self):
        good = self.answers("request", self.LINES)
        for number in range(3):
            self.assertEqual(self.answers("request", self.LINES, "--shard", f"{number}/3"), good[number::3])
        self.assertEqual(self.answers("request", self.LINES, "--shard", "0/1"), good)

    def test_a_broken_line_of_a_shard_has_its_number_in_the_input(self):
        result = execute("request", [self.LINES[0]] * 4 + ["x"], "--shard", "0/2")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"line 5: ", result.stderr)

    def test_wrong_options_are_refused(self):
        for options in (("--shard", "2/2"), ("--shard", "0/0"), ("--shard", "1"), ("--shard", "a/b"),
                        ("--detail", "x"), ("--state", "/nonexistent"), ("--policy", "/nonexistent"),
                        ("--sequence", "--shard", "0/2"), ("--sequence", "--isolate", "fork")):
            with self.subTest(options):
                result = execute("request", [], *options)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertTrue(result.stderr)
        for option in (("--detail", "short"), ("--state", "fresh"), ("--sequence",), ("--policy", "x")):
            with self.subTest(option):
                result = execute("apply", [], *option)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIn(b"only for --mode request", result.stderr)

    def test_bench(self):
        for options in ((), ("--isolate", "reuse")):
            result = execute("request", self.LINES, "--bench", "3", *options)
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            bench = json.loads(result.stdout.splitlines()[1])
            self.assertEqual((bench["lines"], bench["passes"]), (10, 3))
            self.assertGreater(bench["cpu_us"], 0)


class FileTest(RequestTest):
    """Requests with files for an option."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def write(self, name, content):
        path = os.path.join(self.folder, name)
        with open(path, "w") as file:
            file.write(content if isinstance(content, str) else json.dumps(content))
        return path


def condition(key, *values):
    return {"type": "condition", "op": "equals", "key": key, "value": list(values)}


def both(*items, op="and"):
    return {"type": "operator", "op": op, "items": list(items)}


def exception(match, value, key="action", id="00000000-0000-4000-8000-000000000001"):
    return {"match": match, "behavior": {"id": id, "key": key, "value": value}}


class Policy(FileTest):
    ATTACK = RequestIsolation.ATTACK

    def with_policy(self, policy, *arguments, options=(), **more):
        path = self.write("policy.json", policy)
        return self.ask(*arguments, options=("--policy", path, *options), **more)

    def test_the_header_line_names_the_policy(self):
        path = self.write("policy.json", {})
        header = json.loads(execute("request", [], "--policy", path).stdout)
        with open(path, "rb") as file:
            self.assertEqual(header["policy"], hashlib.sha256(file.read()).hexdigest())
        self.assertNotIn("policy", json.loads(execute("request", []).stdout))

    def test_an_empty_policy_changes_nothing(self):
        self.assertEqual(self.with_policy({}, self.ATTACK), self.ask(self.ATTACK))

    def test_ignore_a_parameter(self):
        policy = {"exceptions": [exception(condition("paramName", "q"), "ignore")]}
        answer = self.with_policy(policy, self.ATTACK)
        value, = self.value_of(answer, "url_param", b"q")
        self.assertTrue(value["skipped"])
        scored = value["scans"][-1]["scored"]
        self.assertEqual((scored["ignored"], scored["reported"], scored["accepted"]), (True, False, None))
        self.assertGreater(scored["score"], 0)
        self.assertIsNone(answer["best"]["head"])
        self.assertEqual(answer["verdict"], all_levels("pass"))
        other = self.with_policy(policy, self.ATTACK.replace(b"q=", b"r="))
        self.assertEqual(other["verdict"], all_levels("block"))

    def test_ignore_an_indicator(self):
        plain_answer = self.ask(b"/?q=select")
        policy = {"exceptions": [exception(both(condition("paramName", "q"), condition("indicator", "select")),
                                           "ignore")]}
        answer = self.with_policy(policy, b"/?q=select")
        before = self.value_of(plain_answer, "url_param", b"q")[0]["scans"][-1]["scored"]
        after = self.value_of(answer, "url_param", b"q")[0]["scans"][-1]["scored"]
        self.assertIn(b"select", plain(before["after_filter"]))
        self.assertNotIn(b"select", plain(after["after_filter"]))
        self.assertIn(b"select", plain(after["filtered"]))

    def test_accept_and_reject(self):
        accept = exception(condition("url", "/a"), "accept")
        reject = exception(condition("sourceIP", "198.51.100.0/24"), "reject",
                           id="00000000-0000-4000-8000-000000000002")
        policy = {"exceptions": [accept, reject]}
        accepted = self.with_policy(policy, b"/a" + self.ATTACK[1:])
        self.assertIsNotNone(accepted["best"]["head"])
        self.assertEqual((accepted["verdict"], accepted["blocked_at"]), (all_levels("pass"), all_levels(None)))
        self.assertEqual(accepted["stage2"], {"head": None, "end": None})
        self.assertEqual(self.with_policy(policy, b"/b" + self.ATTACK[1:])["verdict"], all_levels("block"))
        rejected = self.with_policy(policy, b"/b", source="198.51.100.7")
        self.assertEqual((rejected["verdict"], rejected["blocked_at"]), (all_levels("block"), all_levels("head")))
        self.assertIsNone(rejected["best"]["head"])
        self.assertEqual(self.with_policy(policy, b"/b")["verdict"], all_levels("pass"))

    def test_an_exception_can_match_only_at_the_end(self):
        def body(value, action):
            return self.with_policy({"exceptions": [exception(condition("paramName", "d"), action)]}, b"/",
                                    FORM, method=b"POST",
                                    body=b"c=1&d=" + value)

        accepted = body(ENCODED_ATTACK, "accept")
        self.assertIsNotNone(accepted["stage2"]["head"])
        self.assertIsNone(accepted["stage2"]["end"])
        self.assertEqual(accepted["verdict"], all_levels("pass"))
        rejected = body(ENCODED_ATTACK, "reject")
        self.assertEqual((rejected["verdict"], rejected["blocked_at"]), (all_levels("block"), all_levels("end")))

    def test_what_matches_after_the_headers_holds_until_the_end(self):
        policy = {"exceptions": [exception(condition("paramLocation", "url_param"), "accept")]}
        for uri, expected in ((b"/?q=select", "pass"), (b"/?q=1", "block")):
            answer = self.with_policy(policy, uri, FORM, method=b"POST", body=b"c=1&d=" + ENCODED_ATTACK)
            self.assertEqual(answer["best"]["body"]["location"], "body")
            self.assertEqual(answer["verdict"], all_levels(expected))

    def test_more_than_two_conditions(self):
        match = both(condition("url", "/a"), condition("hostName", "example.com"), condition("method", "GET"),
                     condition("sourceIP", "192.0.2.0/24", "198.51.100.0/24"))
        policy = {"exceptions": [exception(match, "accept")]}
        self.assertEqual(self.with_policy(policy, b"/a" + self.ATTACK[1:])["verdict"], all_levels("pass"))
        self.assertEqual(self.with_policy(policy, b"/a" + self.ATTACK[1:], source="203.0.113.1")["verdict"],
                         all_levels("block"))
        self.assertEqual(self.with_policy(policy, b"/a" + self.ATTACK[1:], method=b"PUT")["verdict"],
                         all_levels("block"))

    def test_the_self_test_does_not_depend_on_the_policy(self):
        for policy in (
            {"exceptions": [exception(condition("url", ".*"), "ignore")]},
            {"exceptions": [exception(condition("paramName", ".*"), "ignore")]},
            {"exceptions": [exception(condition("url", ".*"), "accept")]},
            {"parameters": {"max_body_size": "1"}},
        ):
            with self.subTest(policy):
                self.assertEqual(self.with_policy(policy, b"/")["verdict"], all_levels("pass"))

    def test_the_parameters_reach_the_engine(self):
        answer = self.with_policy({"parameters": {"max_body_size": "3"}}, b"/", method=b"POST", body=[b"a=1", b"&b=2"])
        self.assertFalse(self.value_of(answer, "body", b"b"))

    def test_a_request_does_not_change_the_next_one(self):
        path = self.write("policy.json", {"exceptions": [
            exception(both(condition("paramName", "q"), condition("indicator", "select")), "ignore")]})
        lines = [request(b"/?r=select", id=1), request(b"/?q=select", id=2), request(b"/?r=select", id=1)]
        for isolate in ("fork", "reuse"):
            first, _, second = self.answers("request", lines, "--isolate", isolate, "--policy", path)
            self.assertEqual(first, second)

    def test_a_broken_policy_is_refused(self):
        match = condition("url", "/a")
        for name, policy in {
            "no JSON": "x", "no object": "[]", "unknown field": {"exception": []},
            "exceptions are no list": {"exceptions": {}},
            "unknown field of an exception": {"exceptions": [dict(exception(match, "accept"), name="a")]},
            "no match": {"exceptions": [{"behavior": exception(match, "accept")["behavior"]}]},
            "no id": {"exceptions": [{"match": match, "behavior": {"key": "action", "value": "accept"}}]},
            "empty id": {"exceptions": [exception(match, "accept", id="")]},
            "unknown key": {"exceptions": [exception(condition("paramname", "a"), "accept")]},
            "unknown behavior": {"exceptions": [exception(match, "allow")]},
            "log cannot accept": {"exceptions": [exception(match, "accept", key="log")]},
            "unknown op": {"exceptions": [exception({**match, "op": "in"}, "accept")]},
            "unknown operator": {"exceptions": [exception(both(match, match, op="xor"), "accept")]},
            "only one item": {"exceptions": [exception(both(match), "accept")]},
            "no value": {"exceptions": [exception(condition("url"), "accept")]},
            "bad pattern": {"exceptions": [exception(condition("url", "["), "accept")]},
            "bad address": {"exceptions": [exception(condition("sourceIP", "192.0.2.300"), "accept")]},
            "level without --sequence": {"practice": {"webAttackMitigationAction": "High"}},
            "field of the tool": {"practice": {"assetId": "a"}},
            "parameter is no text": {"parameters": {"max_body_size": 3}},
        }.items():
            with self.subTest(name):
                result = execute("request", [request()], "--policy", self.write("policy.json", policy))
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIn(b"policy", result.stderr)


def learned(values):
    """A file with learned data: {key: [value]}."""
    return {
        "version": 3,
        "params": {"minSources": 10, "minIntervals": 5, "intervalDuration": 120, "ratioThreshold": 0.8,
                   "learnPermanently": True, "maxMemoryUsage": 41943040},
        "last_indicators_update": 0,
        "confidence_levels": [],
        "confident_sets": [{"key": key, "value": {"first": sorted(items), "second": 0}}
                           for key, items in sorted(values.items())],
        "latest_index": 0,
    }


class State(FileTest):
    def test_learned_keywords_are_filtered(self):
        self.write("5.data", learned({"url_param#q": ["select"]}))
        for name in (b"q", b"r"):
            before = self.value_of(self.ask(b"/?" + name + b"=select"), "url_param", name)[0]["scans"][-1]["scored"]
            after = self.value_of(self.ask(b"/?" + name + b"=select", options=("--state", self.folder)),
                                  "url_param", name)[0]["scans"][-1]["scored"]
            self.assertEqual(plain(before["filtered"]), [])
            self.assertEqual(plain(after["filtered"]), [b"select"] if name == b"q" else [])
            self.assertEqual(before["score_unfiltered"], after["score_unfiltered"])

    def test_learned_types(self):
        self.write("4.data", learned({"url_param#q": ["local_file_path"]}))
        answer = self.ask(b"/?q=http://example.com/a", options=("--state", self.folder))
        value, = self.value_of(answer, "url_param", b"q")
        self.assertEqual((value["kind"], plain(value["scans"][0]["keywords"])), ("fixed", [b"url_instead_of_file"]))
        self.assertEqual(answer["best"]["head"]["attack_types"], ["URL instead of file"])

    def test_the_folder_is_only_read(self):
        # the engine deletes these files if they are not to be learned for ever
        content = learned({"url_param#q": ["select"]})
        content["params"]["learnPermanently"] = False
        path = self.write("5.data", content)
        lines = [request(b"/?q=select", id=1), request(b"/?q=select", id=1)]
        policy = os.path.join(self.folder, "policy.json")
        self.write("policy.json", {"exceptions": [exception(condition("url", "/b"), "accept")]})
        first, second = self.answers("request", lines, "--isolate", "reuse", "--state", self.folder, "--policy", policy)
        self.assertEqual(first, second)
        with open(path) as file:
            self.assertEqual(json.load(file), content)

    def test_the_header_line_names_the_state(self):
        def state():
            return json.loads(execute("request", [], "--state", self.folder).stdout)["state"]

        self.write("5.data", learned({"url_param#q": ["select"]}))
        first = state()
        self.assertRegex(first, "^[0-9a-f]{64}$")
        self.assertEqual(state(), first)
        self.write("5.data", learned({"url_param#q": ["union"]}))
        self.assertNotEqual(state(), first)

    def test_a_folder_without_learned_data_is_refused(self):
        self.write("other.txt", "")
        result = execute("request", [], "--state", self.folder)
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.write("5.data", "not a state")
        result = execute("request", [], "--state", self.folder)
        self.assertEqual((result.returncode, result.stdout), (1, b""))


class Sequence(FileTest):
    LINES = [request(b"/?q=1", id=1), request(RequestIsolation.ATTACK, id=2), request(b"/?q=1", id=3)]

    def test_the_state_goes_on(self):
        first, attack, last = self.answers("request", self.LINES, "--sequence")
        self.assertNotEqual(first["stage2"], last["stage2"])
        self.assertLess(last["stage2"]["end"]["reputation"], first["stage2"]["end"]["reputation"])
        self.assertEqual((attack["verdict"], attack["blocked_at"]), ({"critical": "block"}, {"critical": "head"}))
        self.assertEqual((last["verdict"], last["blocked_at"]), ({"critical": "pass"}, {"critical": None}))
        self.assertEqual(first["stage2"], self.answers("request", self.LINES)[0]["stage2"])

    def test_the_level_is_that_of_the_policy(self):
        line = [request(b"/?q=select%20union")]
        single, = self.answers("request", line)
        for action, level in (("Low", "critical"), ("Balanced", "high"), ("High", "medium")):
            path = self.write("policy.json", {"practice": {"webAttackMitigationAction": action}})
            answer, = self.answers("request", line, "--sequence", "--policy", path)
            self.assertEqual(answer["verdict"], {level: single["verdict"][level]})
            self.assertEqual(answer["blocked_at"], {level: single["blocked_at"][level]})

    def test_the_header_line_says_so(self):
        self.assertEqual(json.loads(execute("request", [], "--sequence").stdout)["isolate"], "sequence")

    def test_a_line_that_ends_the_process_ends_the_run(self):
        result = execute("request", self.LINES, "--sequence", "--test-abort", "2")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout.splitlines()[-1]), {"id": 2, "error": "signal: 6"})
        self.assertEqual(len(result.stdout.splitlines()), 3)
        self.assertIn(b"line 2: ", result.stderr)


class Run(OracleTest):
    def test_bench_measures_without_answers(self):
        result = execute("decoder", Isolation.LINES, "--bench", "10")
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        _, bench = result.stdout.splitlines()
        bench = json.loads(bench)
        self.assertEqual((bench["lines"], bench["passes"]), (5, 10))
        self.assertGreater(bench["cpu_us"], 0)
        self.assertGreaterEqual(bench["p99_us"], 0)
        self.assertGreater(bench["peak_kib"], 0)

    def test_wrong_options_are_refused(self):
        for name, options in {
            "no data": [ORACLE], "no value": [ORACLE, "--data"], "unknown": [ORACLE, "--data", DATA, "--fast"],
            "unknown mode": [ORACLE, "--data", DATA, "--mode", "x"],
            "unknown isolation": [ORACLE, "--data", DATA, "--isolate", "x"],
            "bench is no number": [ORACLE, "--data", DATA, "--mode", "decoder", "--bench", "x"],
            "no waap.data": [ORACLE, "--data", "/nonexistent", "--mode", "decoder"],
        }.items():
            with self.subTest(name):
                result = subprocess.run(options, input=b"", capture_output=True)
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertTrue(result.stderr)

    def test_the_timeout_has_a_range(self):
        for value, accepted in (("1", True), ("3600", True), ("0", False), ("3601", False),
                                ("4294967297", False), ("999999999999999999", False)):
            with self.subTest(value):
                result = execute("decoder", [], "--timeout", value)
                if accepted:
                    self.assertEqual((result.returncode, result.stderr), (0, b""))
                else:
                    self.assertEqual((result.returncode, result.stdout), (1, b""))
                    self.assertIn(b"--timeout is 1 to 3600", result.stderr)

    def test_the_folder_with_the_data_is_not_changed(self):
        before = {name: os.stat(os.path.join(DATA, name)).st_mtime_ns for name in os.listdir(DATA)}
        self.answers("function", [{"id": 1, "function": "sample-type", "value": ""}])
        after = {name: os.stat(os.path.join(DATA, name)).st_mtime_ns for name in os.listdir(DATA)}
        self.assertEqual(after, before)


class Inputs(OracleTest):
    """request_oracle_inputs.py"""

    def inputs(self, *arguments):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "request_oracle_inputs.py")
        return subprocess.run([sys.executable, script, *arguments], capture_output=True, text=True)

    def test_the_same_inputs_each_time_and_each_has_an_answer(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            for folder in (first, second):
                self.assertEqual(self.inputs("make", folder).returncode, 0)
            for mode in ("decoder", "apply", "function"):
                with open(f"{first}/{mode}.jsonl") as one, open(f"{second}/{mode}.jsonl") as other:
                    lines = one.read().splitlines()
                    self.assertEqual(lines, other.read().splitlines())
                answers = self.answers(mode, lines, "--isolate", "reuse")
                self.assertEqual(len(answers), len(lines))
                self.assertFalse([answer["id"] for answer in answers if isinstance(answer["error"], str)]
                                 if mode == "decoder" else [answer["id"] for answer in answers if "error" in answer])

    def compare(self, case, answer, other, mode="decoder", empty=()):
        """All modes have the same input. The files named in "empty" have no line for it."""
        with tempfile.TemporaryDirectory() as cases, tempfile.TemporaryDirectory() as one, \
                tempfile.TemporaryDirectory() as two:
            for name in ("decoder", "apply", "function"):
                for kind, folder, line in (("cases", cases, case), ("one", one, answer),
                                           ("two", two, other if name == mode else answer)):
                    with open(f"{folder}/{name}.jsonl", "w") as file:
                        if kind != "cases":
                            file.write('{"tool":"request_oracle"}\n')
                        if name != mode or kind not in empty:
                            file.write(json.dumps(dict(line, id=1)) + "\n")
            return self.inputs("compare", cases, one, two)

    def test_only_known_differences_are_accepted(self):
        for name, known, mode, case in (
            ("percent, byte from 0x80", True, "decoder", {"parser": "percent", "chunks": [b64(b"\xc3")]}),
            ("percent, ASCII", False, "decoder", {"parser": "percent", "chunks": [b64(b"a")]}),
            ("other parser", False, "decoder", {"parser": "json", "chunks": [b64(b"\xc3")]}),
            ("utf16, byte from 0x80", True, "function", {"function": "utf16", "value": b64(b"a\0\xe9\0")}),
            ("utf16, ASCII", False, "function", {"function": "utf16", "value": b64(b"a\0b\0")}),
            ("other function", False, "function", {"function": "unescape", "value": b64(b"\xe9")}),
            ("0xFF as second byte", True, "apply", {"value": b64(b"a\xff")}),
            ("0xFF as third byte", False, "apply", {"value": b64(b"ab\xff")}),
        ):
            with self.subTest(name):
                self.assertEqual(self.compare(case, {"x": 1}, {"x": 1}, mode).returncode, 0)
                self.assertEqual(self.compare(case, {"x": 1}, {"x": 2}, mode).returncode, 0 if known else 1)

    def test_missing_answers_are_not_equal(self):
        case = {"parser": "json", "chunks": [b64(b"1")]}
        for empty, message in ((("one",), "decoder: 1 inputs, but 0 and 1 answers\n"),
                               (("two",), "decoder: 1 inputs, but 1 and 0 answers\n"),
                               (("one", "two"), "decoder: 1 inputs, but 0 and 0 answers\n")):
            with self.subTest(empty):
                result = self.compare(case, {"x": 1}, {"x": 1}, empty=empty)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (1, message, ""))

    def test_a_mode_without_inputs_is_not_equal(self):
        case = {"parser": "json", "chunks": [b64(b"1")]}
        result = self.compare(case, {"x": 1}, {"x": 1}, empty=("cases", "one", "two"))
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, "decoder: no inputs\n", ""))


if __name__ == "__main__":
    unittest.main()
