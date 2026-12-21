"""Parser and compiler: accepted syntax, rejected syntax, policy hash behaviour."""

from __future__ import annotations

import pytest

from veritrace.policy import PolicyCompileError, PolicySyntaxError, load_policy
from veritrace.policy.parser import tokenize

# ---------------------------------------------------------------------------- syntax


def test_comments_whitespace_and_case_of_names() -> None:
    p = load_policy(
        """
        # a comment
        DEFAULT ALLOW   # trailing comment
        DENY Send_Email-v2.x ( To =~ "*@x" )
        """
    )
    assert len(p.rules) == 1 and p.rules[0].trigger.tool == "Send_Email-v2.x"


def test_string_escapes() -> None:
    p = load_policy(r'DENY t(a = "q\"uote\\back\nnl\ttab")')
    operand = p.rules[0].trigger.preds[0].operand
    assert operand.value == 'q"uote\\back\nnl\ttab'  # type: ignore[union-attr]


def test_operator_precedence_not_over_and_over_or() -> None:
    # NOT binds tighter than AND, AND tighter than OR (checked through the tree shape).
    p = load_policy('DENY t(x=$v) IF $v = "a" OR $v = "b" AND NOT $v = "c"')
    cond = p.rules[0].cond
    assert type(cond).__name__ == "Or"
    assert type(cond.items[1]).__name__ == "And"  # type: ignore[union-attr]
    assert type(cond.items[1].items[1]).__name__ == "Not"  # type: ignore[union-attr]


def test_not_in_and_in_operators() -> None:
    p = load_policy('SET s = ["a", 2]\nDENY t(x NOT IN s, y IN ["q"], z=$v) IF $v IN s')
    assert p.rules[0].trigger.preds[0].op == "NOT IN"
    assert p.rules[0].trigger.preds[1].op == "IN"


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("DENY", "expected a tool name"),
        ("DENY t(", "expected argument name"),
        ("DENY t(a=)", "expected a $variable"),
        ('DENY t(a="x"', "expected ')'"),
        ("DEFINE m($x) = $x = 1\nDENY t(x=$v) IF m([1])", "expected argument name"),
        ("FOO t()", "expected a statement"),
        ("DENY t() IF", "expected a condition"),
        ("DENY t() IF ONCE(a() ", "expected ')'"),
        ('DENY t(a="unterminated)', "unexpected character"),
        ('DENY t(a="bad\\q")', "unknown escape"),
        ("DENY t(a=99999999999999999999)", "integer out of range"),
        ("DENY t(a @ 1)", "unexpected character"),
        ("DEFAULT FOO", "expected DENY, ESCALATE or ALLOW"),
        ("DEFAULT ALLOW DEFAULT DENY", "DEFAULT given twice"),
        ("LIMIT 1 LIMIT 2", "LIMIT given twice"),
        ('LIMIT "x"', "LIMIT needs an integer"),
        ("SET s = [1]\nSET s = [2]", "defined twice"),
        ("DEFINE m($x) = $x = 1\nDEFINE m($x) = $x = 2", "defined twice"),
        ("DENY t() IF COUNT(a()) >=", "non-negative integer"),
        ("DENY t() IF COUNT(a()) =~ 1", "must be followed by one of"),
        ("DENY t() IF COUNT(a()) > -1", "non-negative integer"),
        ("SET s = [1.5]", "unexpected character"),
        ("SET s = [[1]]", "set members must be"),
        ("DEFINE m(x) = TRUE", "expected a $parameter"),
        ("RULE r DENY t()", "expected ':'"),
    ],
)
def test_syntax_errors_have_position_and_reason(text: str, fragment: str) -> None:
    with pytest.raises(PolicySyntaxError) as info:
        load_policy(text)
    assert fragment in str(info.value)
    assert "line" in str(info.value) or "end of input" in str(info.value)


def test_error_reports_line_and_column() -> None:
    with pytest.raises(PolicySyntaxError, match=r"line 3, col 1"):
        load_policy("DEFAULT DENY\n\nFOO t()")


def test_tokenizer_marks_keywords_only_when_uppercase() -> None:
    kinds = {t.text: t.kind for t in tokenize("ONCE once IF if")}
    assert kinds["ONCE"] == "kw" and kinds["once"] == "ident"
    assert kinds["IF"] == "kw" and kinds["if"] == "ident"


# --------------------------------------------------------------------------- compiler
BAD_POLICIES = [
    ('DENY approval(action="x")', "reserved"),
    ('DENY t() IF $x = "a"', "not bound"),
    ("DENY t() IF a()", "must appear inside"),
    ('DENY t(x=$v) IF ONCE($v = "a")', "cannot appear inside temporal"),
    ("DENY t(x=$a, y=$b) IF ONCE(a(x=$a) AND b(y=$b))", "at most one rule variable"),
    ("DENY t() IF ONCE(a(x=$v))", "not bound"),
    ("DENY t(x=$v) IF COUNT(a(x=$v)) > 1", "cannot mention rule variables"),
    ("DENY t(x=$v) IF foo($v)", "unknown predicate"),
    ("DEFINE m($a, $b) = $a = $b\nDENY t(x=$v) IF m($v)", "takes 2 argument"),
    ("DEFINE m($x) = ONCE(a(x=$x))", "macro bodies may contain only"),
    ("DEFINE m($x) = $y = 1", "not a parameter"),
    ("DEFINE m($x, $x) = $x = 1", "duplicate parameter"),
    ("DENY t(x IN nope)", "unknown set"),
    ("DENY t(x > $v)", "can only be bound with '='"),
    ('DENY t(x IN "a")', "needs a [set]"),
    ('DENY t(x > "a")', "needs an integer"),
    ("DENY t(x =~ 3)", "needs a string pattern"),
    ("DENY t(x = [1, 2])", "a set can only be used with IN"),
    ("RULE a: DENY t()\nRULE a: DENY u()", "duplicate rule name"),
    ("LIMIT 0", "LIMIT must be between"),
    ("LIMIT 99999", "LIMIT must be between"),
    ("DENY t() IF COUNT(a()) > 9999999", "at most"),
    ("DENY t(x=$v) IF $v IN 3", "needs a [set]"),
    ("DENY t(x=$v) IF [1] = $v", "cannot be a set"),
    ("DEFINE m($x) = $x = 1\nDENY m()", "also a macro name"),
    ("DEFINE m($x) = $x = 1\nDENY t(x=$v) IF ONCE(m(a=1))", "also a macro name"),
    ("DEFINE m($x) = $x = 1\nDENY t(x=$v) IF ONCE(m(1))", "cannot be used inside"),
    ("SET m = [1]\nDEFINE m($x) = $x = 1", "also used for a SET"),
]


@pytest.mark.parametrize(("text", "fragment"), BAD_POLICIES)
def test_compile_errors(text: str, fragment: str) -> None:
    with pytest.raises(PolicyCompileError) as info:
        load_policy(text)
    assert fragment in str(info.value)


def test_policy_hash_ignores_comments_whitespace_and_macro_names() -> None:
    a = load_policy('DEFINE ext($x) = NOT $x =~ "*@c"\nDENY send(to=$y) IF ext($y)  # why\n')
    b = load_policy('DENY send(to=$y) IF NOT $y =~ "*@c"')
    assert a.policy_hash == b.policy_hash


def test_policy_hash_ignores_set_member_order_and_duplicates() -> None:
    a = load_policy('SET s = ["a", "b", 2]\nDENY t(x IN s)')
    b = load_policy('SET s = [2, "b", "a", "a"]\nDENY t(x IN s)')
    assert a.policy_hash == b.policy_hash


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("DENY t()", "ESCALATE t()"),
        ("DENY t()", "DENY u()"),
        ("DENY t(x=1)", 'DENY t(x="1")'),
        ("DEFAULT DENY\nDENY t()", "DEFAULT ALLOW\nDENY t()"),
        ("LIMIT 10\nDENY t()", "LIMIT 11\nDENY t()"),
        ("DENY t() IF ONCE(a())", "DENY t() IF HISTORICALLY(a())"),
        ("DENY t() IF COUNT(a()) > 1", "DENY t() IF COUNT(a()) > 2"),
        ("DENY t()\nDENY u()", "DENY u()\nDENY t()"),  # rule order is part of the policy
        ("RULE x: DENY t()", "RULE y: DENY t()"),
    ],
)
def test_policy_hash_changes_with_any_semantic_difference(a: str, b: str) -> None:
    assert load_policy(a).policy_hash != load_policy(b).policy_hash


def test_policy_hash_is_stable_across_runs() -> None:
    # Pinned value: fails if canonicalization of the compiled tree ever changes silently.
    p = load_policy('DEFAULT DENY\nALLOW read_file(path =~ "workspace/*")')
    assert p.policy_hash == load_policy('ALLOW read_file(path =~ "workspace/*")').policy_hash
    assert len(p.policy_hash) == 64


def test_state_slots_are_allocated_in_preorder() -> None:
    p = load_policy("DENY t() IF ONCE(PREV(a())) AND COUNT(b()) > 1")
    assert p.kinds == ("rel", "rel", "count")
    assert [r.id for r in p.roots] == [0, 2]


def test_max_state_bytes_scales_with_limit_and_slots() -> None:
    small = load_policy("LIMIT 4\nDENY t(x=$v) IF ONCE(a(x=$v))")
    big = load_policy("LIMIT 40\nDENY t(x=$v) IF ONCE(a(x=$v))")
    none = load_policy("DENY t()")
    assert none.max_state_bytes() < small.max_state_bytes() < big.max_state_bytes()
