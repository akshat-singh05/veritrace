"""Lexer and recursive-descent parser for the VeriTrace policy language.

Role in the invention (element 1): turns policy text into a syntax tree. Parsing is
deliberately small and strict so that the language is easy to explain and audit. No
evaluation happens here, and nothing here uses an LLM.

Grammar (keywords are upper case, ``#`` starts a comment)::

    policy    := statement*
    statement := [RULE name ":"] (DENY | ESCALATE | ALLOW) pattern [IF formula]
               | DEFINE name "(" $p {"," $p} ")" "=" formula
               | SET name "=" "[" literal {"," literal} "]"
               | DEFAULT (DENY | ESCALATE | ALLOW)
               | LIMIT int
    pattern   := (name | "*") "(" [argpred {"," argpred}] ")"
    argpred   := key op operand            op: = != =~ !~ < <= > >= IN NOT IN
    formula   := and {OR and}
    and       := since {AND since}
    since     := unary [SINCE unary]
    unary     := NOT unary | primary
    primary   := "(" formula ")" | TRUE | FALSE
               | (ONCE | HISTORICALLY | PREV) "(" formula ")"
               | COUNT "(" formula ")" op int
               | name "(" [argpred...] ")"          event atom (inside temporal operators)
               | name "(" operand {"," operand} ")" macro call
               | operand cmp operand                value predicate on rule variables
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import NamedTuple

from veritrace.policy.events import MAX_INT, Scalar
from veritrace.policy.nodes import (
    COUNT_OPS,
    And,
    ArgPred,
    Atom,
    Cmp,
    Count,
    FalseF,
    Formula,
    Hist,
    Lit,
    Macro,
    MacroCall,
    Not,
    Once,
    Operand,
    Or,
    Pattern,
    Prev,
    SetLit,
    SetRef,
    Since,
    TrueF,
    Var,
)
from veritrace.policy.verdict import Verdict


class PolicyError(ValueError):
    """Base class for policy syntax and compile errors. Callers must fail closed."""


class PolicySyntaxError(PolicyError):
    """Policy text could not be parsed."""


KEYWORDS = frozenset(
    {
        "DENY", "ESCALATE", "ALLOW", "RULE", "DEFINE", "SET", "DEFAULT", "LIMIT", "IF",
        "AND", "OR", "NOT", "ONCE", "HISTORICALLY", "PREV", "SINCE", "COUNT", "TRUE",
        "FALSE", "IN",
    }
)  # fmt: skip

_VERDICT_KW = {"DENY": Verdict.DENY, "ESCALATE": Verdict.ESCALATE, "ALLOW": Verdict.ALLOW}

_TOKEN_RE = re.compile(
    r"""
      (?P<ws>[ \t\r\n]+)
    | (?P<comment>\#[^\n]*)
    | (?P<string>"(?:[^"\\\n]|\\.)*")
    | (?P<var>\$[A-Za-z_][A-Za-z0-9_]*)
    | (?P<int>-?[0-9]+)
    | (?P<op>=~|!~|!=|<=|>=|=|<|>)
    | (?P<punct>[()\[\],:])
    | (?P<star>\*)
    | (?P<ident>[A-Za-z_][A-Za-z0-9_.\-]*)
    """,
    re.VERBOSE,
)


class Tok(NamedTuple):
    """A lexical token. ``value`` holds the decoded string/int for literals."""

    kind: str
    text: str
    value: Scalar | None
    pos: int


@dataclass
class RawRule:
    """A rule as written, before macro expansion and validation."""

    label: str | None
    verdict: Verdict
    trigger: Pattern
    cond: Formula
    pos: int


@dataclass
class Parsed:
    """Everything the parser found, in source order."""

    rules: list[RawRule] = field(default_factory=list)
    macros: dict[str, Macro] = field(default_factory=dict)
    sets: dict[str, tuple[Scalar, ...]] = field(default_factory=dict)
    default: Verdict | None = None
    limit: int | None = None


def _line_col(src: str, pos: int) -> tuple[int, int]:
    line = src.count("\n", 0, pos) + 1
    col = pos - (src.rfind("\n", 0, pos) + 1) + 1
    return line, col


def _unescape(raw: str, src: str, pos: int) -> str:
    body = raw[1:-1]
    out: list[str] = []
    i = 0
    simple = {"\\": "\\", '"': '"', "n": "\n", "t": "\t"}
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt not in simple:
            line, col = _line_col(src, pos)
            raise PolicySyntaxError(f"line {line}, col {col}: unknown escape \\{nxt}")
        out.append(simple[nxt])
        i += 2
    return "".join(out)


def tokenize(src: str) -> list[Tok]:
    """Split policy text into tokens (whitespace and comments dropped)."""
    toks: list[Tok] = []
    pos = 0
    while pos < len(src):
        m = _TOKEN_RE.match(src, pos)
        if m is None:
            line, col = _line_col(src, pos)
            raise PolicySyntaxError(f"line {line}, col {col}: unexpected character {src[pos]!r}")
        kind = m.lastgroup or ""
        text = m.group()
        if kind in ("ws", "comment"):
            pass
        elif kind == "string":
            toks.append(Tok("string", text, _unescape(text, src, pos), pos))
        elif kind == "int":
            value = int(text)
            if abs(value) > MAX_INT:
                line, col = _line_col(src, pos)
                raise PolicySyntaxError(f"line {line}, col {col}: integer out of range")
            toks.append(Tok("int", text, value, pos))
        elif kind == "ident" and text in KEYWORDS:
            toks.append(Tok("kw", text, None, pos))
        else:
            toks.append(Tok(kind, text, None, pos))
        pos = m.end()
    toks.append(Tok("eof", "", None, len(src)))
    return toks


class _Parser:
    def __init__(self, src: str) -> None:
        self.src = src
        self.toks = tokenize(src)
        self.i = 0

    # -- token helpers ---------------------------------------------------------------------
    def peek(self, offset: int = 0) -> Tok:
        return self.toks[min(self.i + offset, len(self.toks) - 1)]

    def next(self) -> Tok:
        tok = self.toks[self.i]
        if tok.kind != "eof":
            self.i += 1
        return tok

    def error(self, message: str, tok: Tok | None = None) -> PolicySyntaxError:
        t = tok or self.peek()
        line, col = _line_col(self.src, t.pos)
        found = "end of input" if t.kind == "eof" else repr(t.text)
        return PolicySyntaxError(f"line {line}, col {col}: {message} (found {found})")

    def is_kw(self, word: str, offset: int = 0) -> bool:
        t = self.peek(offset)
        return t.kind == "kw" and t.text == word

    def is_punct(self, ch: str, offset: int = 0) -> bool:
        t = self.peek(offset)
        return t.kind == "punct" and t.text == ch

    def expect_kw(self, word: str) -> Tok:
        if not self.is_kw(word):
            raise self.error(f"expected {word}")
        return self.next()

    def expect_punct(self, ch: str) -> Tok:
        if not self.is_punct(ch):
            raise self.error(f"expected {ch!r}")
        return self.next()

    def expect_ident(self, what: str) -> Tok:
        if self.peek().kind != "ident":
            raise self.error(f"expected {what}")
        return self.next()

    # -- statements ------------------------------------------------------------------------
    def parse(self) -> Parsed:
        out = Parsed()
        while self.peek().kind != "eof":
            self.statement(out)
        return out

    def statement(self, out: Parsed) -> None:
        tok = self.peek()
        if tok.kind != "kw":
            raise self.error(
                "expected a statement (RULE, DENY, ESCALATE, ALLOW, DEFINE, SET, DEFAULT, LIMIT)"
            )
        if tok.text in ("RULE", *_VERDICT_KW):
            out.rules.append(self.rule())
        elif tok.text == "DEFINE":
            macro = self.define()
            if macro.name in out.macros:
                raise self.error(f"macro {macro.name!r} is defined twice", tok)
            out.macros[macro.name] = macro
        elif tok.text == "SET":
            self.next()
            name = self.expect_ident("set name").text
            if name in out.sets:
                raise self.error(f"set {name!r} is defined twice", tok)
            self.expect_op("=")
            out.sets[name] = self.set_literal().values
        elif tok.text == "DEFAULT":
            if out.default is not None:
                raise self.error("DEFAULT given twice", tok)
            self.next()
            out.default = self.verdict()
        elif tok.text == "LIMIT":
            if out.limit is not None:
                raise self.error("LIMIT given twice", tok)
            self.next()
            t = self.next()
            if t.kind != "int" or not isinstance(t.value, int):
                raise self.error("LIMIT needs an integer", t)
            out.limit = t.value
        else:
            raise self.error("expected a statement")

    def verdict(self) -> Verdict:
        t = self.peek()
        if t.kind != "kw" or t.text not in _VERDICT_KW:
            raise self.error("expected DENY, ESCALATE or ALLOW")
        self.next()
        return _VERDICT_KW[t.text]

    def rule(self) -> RawRule:
        start = self.peek()
        label: str | None = None
        if self.is_kw("RULE"):
            self.next()
            label = self.expect_ident("rule name").text
            self.expect_punct(":")
        verdict = self.verdict()
        trigger = self.pattern()
        cond: Formula = TrueF()
        if self.is_kw("IF"):
            self.next()
            cond = self.formula()
        line, _ = _line_col(self.src, start.pos)
        return RawRule(label, verdict, trigger, cond, line)

    def define(self) -> Macro:
        start = self.expect_kw("DEFINE")
        name = self.expect_ident("macro name").text
        self.expect_punct("(")
        params: list[str] = []
        while True:
            t = self.next()
            if t.kind != "var":
                raise self.error("expected a $parameter", t)
            params.append(t.text[1:])
            if self.is_punct(","):
                self.next()
                continue
            break
        self.expect_punct(")")
        self.expect_op("=")
        body = self.formula()
        line, _ = _line_col(self.src, start.pos)
        return Macro(name, tuple(params), body, line)

    def expect_op(self, text: str) -> None:
        t = self.peek()
        if t.kind != "op" or t.text != text:
            raise self.error(f"expected {text!r}")
        self.next()

    # -- patterns and operands -------------------------------------------------------------
    def pattern(self) -> Pattern:
        t = self.peek()
        if t.kind not in ("ident", "star"):
            raise self.error("expected a tool name or *")
        self.next()
        self.expect_punct("(")
        preds = self.argpreds()
        self.expect_punct(")")
        return Pattern(t.text, preds)

    def argpreds(self) -> tuple[ArgPred, ...]:
        preds: list[ArgPred] = []
        if self.is_punct(")"):
            return ()
        while True:
            key = self.expect_ident("argument name").text
            op = self.cmp_op()
            preds.append(ArgPred(key, op, self.operand()))
            if self.is_punct(","):
                self.next()
                continue
            break
        return tuple(preds)

    def cmp_op(self) -> str:
        t = self.peek()
        if t.kind == "op":
            self.next()
            return t.text
        if self.is_kw("IN"):
            self.next()
            return "IN"
        if self.is_kw("NOT") and self.is_kw("IN", 1):
            self.next()
            self.next()
            return "NOT IN"
        raise self.error("expected a comparison operator")

    def operand(self) -> Operand:
        t = self.peek()
        if t.kind == "var":
            self.next()
            return Var(t.text[1:])
        if t.kind in ("string", "int") and t.value is not None:
            self.next()
            return Lit(t.value)
        if self.is_punct("["):
            return self.set_literal()
        if t.kind == "ident" and not self.is_punct("(", 1):
            self.next()
            return SetRef(t.text)
        raise self.error("expected a $variable, string, integer, [set] or set name")

    def set_literal(self) -> SetLit:
        self.expect_punct("[")
        values: list[Scalar] = []
        while not self.is_punct("]"):
            t = self.next()
            if t.kind not in ("string", "int") or t.value is None:
                raise self.error("set members must be strings or integers", t)
            values.append(t.value)
            if self.is_punct(","):
                self.next()
            elif not self.is_punct("]"):
                raise self.error("expected ',' or ']'")
        self.expect_punct("]")
        return SetLit(tuple(values))

    # -- formulas --------------------------------------------------------------------------
    def formula(self) -> Formula:
        items = [self.and_()]
        while self.is_kw("OR"):
            self.next()
            items.append(self.and_())
        return items[0] if len(items) == 1 else Or(tuple(items))

    def and_(self) -> Formula:
        items = [self.since()]
        while self.is_kw("AND"):
            self.next()
            items.append(self.since())
        return items[0] if len(items) == 1 else And(tuple(items))

    def since(self) -> Formula:
        left = self.unary()
        if self.is_kw("SINCE"):
            self.next()
            return Since(left, self.unary())
        return left

    def unary(self) -> Formula:
        if self.is_kw("NOT") and not self.is_kw("IN", 1):
            self.next()
            return Not(self.unary())
        return self.primary()

    def primary(self) -> Formula:
        t = self.peek()
        if self.is_punct("("):
            self.next()
            inner = self.formula()
            self.expect_punct(")")
            return inner
        if t.kind == "kw":
            if t.text == "TRUE":
                self.next()
                return TrueF()
            if t.text == "FALSE":
                self.next()
                return FalseF()
            if t.text in ("ONCE", "HISTORICALLY", "PREV"):
                self.next()
                self.expect_punct("(")
                inner = self.formula()
                self.expect_punct(")")
                if t.text == "ONCE":
                    return Once(inner)
                return Hist(inner) if t.text == "HISTORICALLY" else Prev(inner)
            if t.text == "COUNT":
                return self.count()
        if t.kind in ("ident", "star") and self.is_punct("(", 1):
            return self.call()
        if t.kind in ("var", "string", "int") or self.is_punct("["):
            left = self.operand()
            op = self.cmp_op()
            return Cmp(left, op, self.operand())
        raise self.error("expected a condition")

    def count(self) -> Formula:
        self.expect_kw("COUNT")
        self.expect_punct("(")
        inner = self.formula()
        self.expect_punct(")")
        op_tok = self.next()
        if op_tok.kind != "op" or op_tok.text not in COUNT_OPS:
            raise self.error("COUNT(...) must be followed by one of = != < <= > >=", op_tok)
        n_tok = self.next()
        if n_tok.kind != "int" or not isinstance(n_tok.value, int) or n_tok.value < 0:
            raise self.error("COUNT comparison needs a non-negative integer", n_tok)
        return Count(inner, op_tok.text, n_tok.value)

    def call(self) -> Formula:
        name = self.next().text
        self.expect_punct("(")
        nxt = self.peek()
        if nxt.kind in ("var", "string", "int"):
            args: list[Operand] = [self.operand()]
            while self.is_punct(","):
                self.next()
                args.append(self.operand())
            self.expect_punct(")")
            return MacroCall(name, tuple(args))
        preds = self.argpreds()
        self.expect_punct(")")
        return Atom(Pattern(name, preds))


def parse(src: str) -> Parsed:
    """Parse policy text. Raises ``PolicySyntaxError`` with line and column on any problem."""
    return _Parser(src).parse()
