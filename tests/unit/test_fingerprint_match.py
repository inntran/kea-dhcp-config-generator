"""Unit tests for fingerprints/match.py — condition tree rendering."""

import pytest

from kea_dhcp_config_generator.fingerprints.match import render_match

W = "rule 'R' test_conditions"


def r(node):
    return render_match(node, where=W)


def test_string_leaf_verbatim():
    assert r("option[55].hex == 0x01") == "option[55].hex == 0x01"


def test_all_of_any_of_not_expression_equals_any_of():
    assert r({"all_of": ["A", "B"]}) == "A and B"
    assert r({"any_of": ["A", "B"]}) == "A or B"
    assert r({"not": "A"}) == "not (A)"
    assert r({"expression": "v", "equals_any_of": ["0x1", "0x2"]}) == "v == 0x1 or v == 0x2"


def test_nested_parens():
    assert r({"all_of": ["A", {"any_of": ["B", "C"]}]}) == "A and (B or C)"
    assert r({"any_of": [{"all_of": ["A", "B"]}, "C"]}) == "(A and B) or C"
    assert (
        r({"all_of": ["A", {"expression": "v", "equals_any_of": ["1", "2"]}]})
        == "A and (v == 1 or v == 2)"
    )


def test_single_item_groups_unwrapped():
    assert r({"all_of": ["A", {"any_of": ["B"]}]}) == "A and B"
    assert (
        r({"any_of": [{"all_of": ["A"]}, {"expression": "v", "equals_any_of": ["1"]}]})
        == "A or v == 1"
    )


def test_top_level_not_wrapped():
    assert r({"not": {"any_of": ["A", "B"]}}) == "not (A or B)"


def test_compound_leaf_and_expression_wrapped():
    assert r({"all_of": ["A or B", "C"]}) == "(A or B) and C"
    assert r({"all_of": ["not A", "C"]}) == "(not A) and C"
    assert r({"expression": "a and b", "equals_any_of": ["1"]}) == "(a and b) == 1"


def test_and_or_inside_string_literal_not_wrapped():
    assert r({"all_of": ["x == 'a or b'", "C"]}) == "x == 'a or b' and C"


def test_parenthesized_leaf_not_rewrapped():
    assert r({"all_of": ["(A or B)", "C"]}) == "(A or B) and C"


@pytest.mark.parametrize(
    ("node", "fragment"),
    [
        ({"all_of": []}, "test_conditions.all_of: list must not be empty"),
        ({"any_of": []}, "list must not be empty"),
        ({}, "exactly one of"),
        ({"all_of": ["A"], "any_of": ["B"]}, "exactly one of"),
        ({"all_of": ["A"], "extra": 1}, "exactly one of"),
        ({"bogus": 1}, "exactly one of"),
        ({"expression": "v", "equals_any_of": ["1"], "x": 1}, "exactly the keys"),
        ({"expression": "v"}, "'equals_any_of' is required alongside 'expression'"),
        ({"equals_any_of": ["1"]}, "'expression' is required alongside 'equals_any_of'"),
        (
            {"expression": "v", "equals_any_of": []},
            "test_conditions.equals_any_of: list must not be empty",
        ),
        ({"expression": "", "equals_any_of": ["1"]}, "test_conditions.expression"),
        ({"expression": 5, "equals_any_of": ["1"]}, "test_conditions.expression"),
        ({"expression": "v", "equals_any_of": [""]}, "test_conditions.equals_any_of[0]"),
        (
            {"all_of": [""]},
            "test_conditions.all_of[0]: expression must be a non-empty string",
        ),
        ({"all_of": [" "]}, "non-empty"),
        ({"all_of": [5]}, "test_conditions.all_of[0]: node must be"),
        (5, "node must be a string or mapping"),
        (None, "node must be"),
        ([], "node must be"),
        ({"not": ""}, "test_conditions.not"),
        ({"all_of": "A"}, "must be a list"),
    ],
)
def test_errors(node, fragment):
    with pytest.raises(ValueError, match="rule 'R' test_conditions") as exc:
        r(node)
    assert fragment in str(exc.value)


def test_int_in_item_suggests_quoting_with_nested_path():
    node = {
        "all_of": [
            "A",
            "B",
            {
                "any_of": [
                    "C",
                    "D",
                    {"expression": "v", "equals_any_of": ["0x1", "0x2", 0x0103]},
                ]
            },
        ]
    }
    with pytest.raises(ValueError) as exc:
        r(node)
    msg = str(exc.value)
    assert "rule 'R' test_conditions.all_of[2].any_of[2].equals_any_of[2]" in msg
    assert "quote" in msg


@pytest.mark.parametrize(
    "leaf",
    ["A or\nB", "A\tand B", "(A)or(B)", "not(A)", "not\tA", "\n  not A"],
)
def test_whitespace_and_paren_variants_wrapped(leaf):
    assert r({"all_of": [leaf, "C"]}) == f"({leaf}) and C"


@pytest.mark.parametrize(
    "leaf",
    [
        "option[60].text == x",
        "member('android') == 1",
        "origin_x == 1",
        "option[55].hex == 0x0103060f2179f9",
        "substring(option[61].hex, 0, 1) == 0x01",
        "f(a or b) == 1",
        "notify == 1",
    ],
)
def test_identifiers_and_simple_leaves_not_wrapped(leaf):
    assert r({"all_of": [leaf, "C"]}) == f"{leaf} and C"


def test_all_of_multiline_or_rendering():
    assert r({"all_of": ["A or\nB", "C"]}) == "(A or\nB) and C"
