#!/usr/bin/env python3
"""Tests of request_oracle. Usage: request_oracle_ut.py <path of request_oracle> [<folder with waap.data>]"""

import base64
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
