"""Render a YAML fingerprint 'test_conditions' tree to a one-line Kea test string.

Node forms:
  "expr"                       a Kea expression, used verbatim
  {all_of: [node, ...]}        terms joined with ' and '
  {any_of: [node, ...]}        terms joined with ' or '
  {not: node}                  'not (' + rendered + ')'
  {expression: expr, equals_any_of: [x, ...]}  'expr == x' terms joined with ' or '
"""

from typing import Any

_GROUP_KEYS = ("all_of", "any_of", "not")
_HEX_HINT = ' (quote hex values such as "0x01" so YAML keeps them as strings)'


def render_match(node: Any, *, where: str) -> str:
    """Render a condition tree; the top-level result is never wrapped in parentheses."""
    return _render(node, where)[0]


def _render(node: Any, where: str) -> tuple[str, bool]:
    """Return (text, is_compound); compound text needs parens when nested in all/any."""
    if isinstance(node, str):
        return _leaf(node, where), False
    if not isinstance(node, dict):
        raise ValueError(f"{where}: node must be a string or mapping, got {_kind(node)}")

    keys = set(node)
    if keys == {"expression", "equals_any_of"}:
        return _render_equals_any_of(node, where)
    if "expression" in keys or "equals_any_of" in keys:
        if keys <= {"expression", "equals_any_of"}:
            missing = "equals_any_of" if "expression" in keys else "expression"
            raise ValueError(f"{where}: '{missing}' is required alongside '{_other(missing)}'")
        raise ValueError(
            f"{where}: 'expression'/'equals_any_of' form must have exactly the "
            "keys expression and equals_any_of"
        )
    present = [key for key in _GROUP_KEYS if key in keys]
    if len(present) != 1 or len(keys) != 1:
        raise ValueError(
            f"{where}: mapping must have exactly one of "
            "all_of/any_of/not (or expression and equals_any_of), "
            f"got keys {sorted(map(str, keys))}"
        )

    key = present[0]
    if key == "not":
        inner, _ = _render(node["not"], f"{where}.not")
        return f"not ({inner})", False

    items = node[key]
    if not isinstance(items, list):
        raise ValueError(f"{where}.{key}: must be a list, got {_kind(items)}")
    if not items:
        raise ValueError(f"{where}.{key}: list must not be empty")
    terms = []
    for index, child in enumerate(items):
        text, compound = _render(child, f"{where}.{key}[{index}]")
        terms.append(f"({text})" if compound else text)
    joiner = " and " if key == "all_of" else " or "
    return joiner.join(terms), len(terms) > 1


def _render_equals_any_of(node: dict, where: str) -> tuple[str, bool]:
    expression = node["expression"]
    if not isinstance(expression, str) or not expression.strip():
        raise ValueError(f"{where}.expression: must be a non-empty string{_hint(expression)}")
    items = node["equals_any_of"]
    if not isinstance(items, list):
        raise ValueError(f"{where}.equals_any_of: must be a list, got {_kind(items)}")
    if not items:
        raise ValueError(f"{where}.equals_any_of: list must not be empty")
    subject = _wrap_if_compound(expression)
    terms = []
    for index, item in enumerate(items):
        if not isinstance(item, str) or not item.strip():
            raise ValueError(
                f"{where}.equals_any_of[{index}]: must be a non-empty string{_hint(item)}"
            )
        terms.append(f"{subject} == {item}")
    return " or ".join(terms), len(terms) > 1


def _leaf(text: str, where: str) -> str:
    if not text.strip():
        raise ValueError(f"{where}: expression must be a non-empty string")
    return _wrap_if_compound(text)


def _wrap_if_compound(text: str) -> str:
    return f"({text})" if _needs_parens(text) else text


def _needs_parens(text: str) -> bool:
    """Detect a top-level and/or/leading not, skipping '...' literals and (...) groups."""
    depth = 0
    in_quote = False
    first_word_seen = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            in_quote = ch != "'"
        elif ch == "'":
            in_quote = True
            first_word_seen = True
        elif ch == "(":
            depth += 1
            first_word_seen = True
        elif ch == ")":
            depth -= 1
        elif ch.isalnum() or ch == "_":
            j = i
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            word = text[i:j]
            if depth == 0 and (word in ("and", "or") or (word == "not" and not first_word_seen)):
                return True
            first_word_seen = True
            i = j
            continue
        elif not ch.isspace():
            first_word_seen = True
        i += 1
    return False


def _other(key: str) -> str:
    return "expression" if key == "equals_any_of" else "equals_any_of"


def _kind(obj: Any) -> str:
    return type(obj).__name__


def _hint(obj: Any) -> str:
    return f", got {_kind(obj)}{_HEX_HINT}" if not isinstance(obj, str) else ""
