"""Compiler: validates a parsed policy and produces an immutable, hashable ``Policy``.

Role in the invention (element 1): decides, once and statically, everything the monitor
needs to be deterministic and bounded:

* macros (``DEFINE``) and named sets (``SET``) are expanded away, so the executed tree has
  no indirection;
* every temporal operator gets a numbered state slot (``id``) in pre-order, which fixes the
  layout of the serialized monitor state;
* each *outermost* temporal formula may mention at most one rule variable, which is what lets
  its state be a single finite-or-cofinite set (see ``rel.py``);
* the canonical form of the result is hashed to give the ``policy_hash``.

Anything the compiler cannot prove safe is rejected with ``PolicyCompileError``.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from veritrace.canon import digest
from veritrace.policy.events import APPROVAL_TOOL, Scalar, scalar_sort_key
from veritrace.policy.nodes import (
    CMP_OPS,
    ORDER_OPS,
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
    Rule,
    SetLit,
    SetRef,
    Since,
    TemporalNode,
    TrueF,
    Var,
    canonical,
)
from veritrace.policy.parser import Parsed, PolicyError, RawRule, parse
from veritrace.policy.rel import MAX_BOUND_LEN
from veritrace.policy.verdict import Verdict

DEFAULT_LIMIT = 64
MAX_LIMIT = 10_000
MAX_COUNT = 1_000_000  # counters saturate at n + 1, so they need at most 7 digits
FORMAT_VERSION = 1


class PolicyCompileError(PolicyError):
    """The policy parsed but is not valid (unbound variable, bad nesting, unknown name, ...)."""


@dataclass(frozen=True)
class Policy:
    """A compiled policy. Immutable; ``policy_hash`` identifies it exactly."""

    rules: tuple[Rule, ...]
    default: Verdict
    limit: int
    kinds: tuple[str, ...]  # per state slot: "rel" (a Rel set) or "count" (a saturating counter)
    roots: tuple[TemporalNode, ...]  # outermost temporal formulas, evaluated every step
    policy_hash: str

    def canonical(self) -> dict[str, Any]:
        """The structure that is hashed. Source text, comments and macro names are excluded."""
        return _canonical_body(self.rules, self.default, self.limit, self.kinds)

    def max_state_bytes(self) -> int:
        """A proven upper bound on the length of the serialized monitor state, in bytes.

        Each ``rel`` slot holds at most ``limit`` values, each at most ``MAX_BOUND_LEN``
        characters (a character expands to at most 6 bytes of JSON), plus punctuation. Each
        ``count`` slot is one small integer. Hence the state never grows with trace length.
        """
        per_value = 6 * MAX_BOUND_LEN + 3
        total = len('{"nodes":[],"v":1}')
        total += len('"grants":[],') + self.limit * 67  # outstanding single-use approvals
        for i, kind in enumerate(self.kinds):
            total += (1 if i else 0) + (
                len('{"cof":false,"vals":[]}') + self.limit * per_value
                if kind == "rel"
                else len('{"n":}') + 7
            )
        return total


def _canonical_body(
    rules: tuple[Rule, ...], default: Verdict, limit: int, kinds: tuple[str, ...]
) -> dict[str, Any]:
    return {
        "v": FORMAT_VERSION,
        "default": default.value,
        "limit": limit,
        "kinds": list(kinds),
        "rules": [canonical(r) for r in rules],
    }


def _sorted_set(values: tuple[Scalar, ...]) -> SetLit:
    return SetLit(tuple(sorted(set(values), key=scalar_sort_key)))


def _collect_vars(node: Formula) -> set[str]:
    if isinstance(node, Atom):
        return {p.operand.name for p in node.pattern.preds if isinstance(p.operand, Var)}
    if isinstance(node, Not | Once | Hist | Prev | Count):
        return _collect_vars(node.item)
    if isinstance(node, And | Or):
        return set().union(*(_collect_vars(i) for i in node.items))
    if isinstance(node, Since):
        return _collect_vars(node.left) | _collect_vars(node.right)
    return set()


def _subst_operand(o: Operand, mapping: dict[str, Operand]) -> Operand:
    return mapping.get(o.name, o) if isinstance(o, Var) else o


def _subst(node: Formula, mapping: dict[str, Operand]) -> Formula:
    if isinstance(node, Cmp):
        return Cmp(_subst_operand(node.left, mapping), node.op, _subst_operand(node.right, mapping))
    if isinstance(node, Not):
        return Not(_subst(node.item, mapping))
    if isinstance(node, And):
        return And(tuple(_subst(i, mapping) for i in node.items))
    if isinstance(node, Or):
        return Or(tuple(_subst(i, mapping) for i in node.items))
    return node


class _Compiler:
    def __init__(self, parsed: Parsed) -> None:
        self.parsed = parsed
        self.kinds: list[str] = []
        self.roots: list[TemporalNode] = []
        self.where = "policy"

    def fail(self, message: str) -> PolicyCompileError:
        return PolicyCompileError(f"{self.where}: {message}")

    # -- whole policy ------------------------------------------------------------------------
    def compile(self) -> Policy:
        p = self.parsed
        for macro in p.macros.values():
            self.check_macro(macro)
        limit = DEFAULT_LIMIT if p.limit is None else p.limit
        if not 1 <= limit <= MAX_LIMIT:
            raise self.fail(f"LIMIT must be between 1 and {MAX_LIMIT}")
        rules: list[Rule] = []
        seen: set[str] = set()
        for index, raw in enumerate(p.rules):
            rule = self.rule(index, raw)
            if rule.id in seen:
                raise self.fail(f"duplicate rule name {rule.id!r}")
            seen.add(rule.id)
            rules.append(rule)
        default = p.default or Verdict.DENY
        kinds = tuple(self.kinds)
        rule_tuple = tuple(rules)
        body = _canonical_body(rule_tuple, default, limit, kinds)
        return Policy(rule_tuple, default, limit, kinds, tuple(self.roots), digest(body))

    def check_macro(self, macro: Macro) -> None:
        self.where = f"DEFINE {macro.name} (line {macro.pos})"
        if len(set(macro.params)) != len(macro.params):
            raise self.fail("duplicate parameter name")
        if macro.name in self.parsed.sets:
            raise self.fail("name is also used for a SET")
        self.check_macro_body(macro.body, set(macro.params))

    def check_macro_body(self, node: Formula, params: set[str]) -> None:
        if isinstance(node, TrueF | FalseF):
            return
        if isinstance(node, Cmp):
            for o in (node.left, node.right):
                if isinstance(o, Var) and o.name not in params:
                    raise self.fail(f"${o.name} is not a parameter of this macro")
            return
        if isinstance(node, Not):
            self.check_macro_body(node.item, params)
        elif isinstance(node, And | Or):
            for item in node.items:
                self.check_macro_body(item, params)
        else:
            raise self.fail(
                "macro bodies may contain only comparisons and AND / OR / NOT "
                "(no temporal operators, event patterns or other macros)"
            )

    # -- rules -------------------------------------------------------------------------------
    def rule(self, index: int, raw: RawRule) -> Rule:
        rid = raw.label or f"rule_{index}"
        self.where = f"rule {rid} (line {raw.pos})"
        if raw.trigger.tool == APPROVAL_TOOL:
            raise self.fail(
                "'approval' is a reserved event kind and cannot be a rule trigger; "
                "approvals enter the monitor as events and are matched inside ONCE(...) etc."
            )
        if raw.trigger.tool in self.parsed.macros:
            raise self.fail(f"{raw.trigger.tool!r} is also a macro name")
        trigger = self.pattern(raw.trigger)
        bound = {p.operand.name for p in trigger.preds if isinstance(p.operand, Var)}
        cond = self.expand(raw.cond, temporal=False, bound=bound)
        return Rule(rid, raw.verdict, trigger, cond, raw.pos)

    # -- patterns and operands ---------------------------------------------------------------
    def resolve(self, o: Operand, bound: set[str] | None = None) -> Operand:
        if isinstance(o, SetRef):
            if o.name not in self.parsed.sets:
                raise self.fail(f"unknown set {o.name!r}")
            return _sorted_set(self.parsed.sets[o.name])
        if isinstance(o, SetLit):
            return _sorted_set(o.values)
        if isinstance(o, Var) and bound is not None and o.name not in bound:
            raise self.fail(f"variable ${o.name} is not bound by the rule's trigger pattern")
        return o

    def check_op(self, op: str, right: Operand) -> None:
        """Validate an operator against the (resolved) right operand."""
        if op not in CMP_OPS:
            raise self.fail(f"unknown operator {op!r}")
        if op in ("IN", "NOT IN"):
            if not isinstance(right, SetLit):
                raise self.fail(f"{op} needs a [set] or a named SET on its right-hand side")
        elif isinstance(right, SetLit):
            raise self.fail(f"a set can only be used with IN / NOT IN, not {op}")
        elif isinstance(right, Lit):
            if op in ORDER_OPS and not isinstance(right.value, int):
                raise self.fail(f"{op} needs an integer on its right-hand side")
            if op in ("=~", "!~") and not isinstance(right.value, str):
                raise self.fail(f"{op} needs a string pattern on its right-hand side")

    def pattern(self, pat: Pattern) -> Pattern:
        preds: list[ArgPred] = []
        for pred in pat.preds:
            operand = self.resolve(pred.operand)
            if isinstance(operand, Var) and pred.op != "=":
                raise self.fail(
                    f"in an event pattern a variable can only be bound with '=' "
                    f"(argument {pred.key!r})"
                )
            if not isinstance(operand, Var):
                self.check_op(pred.op, operand)
            preds.append(ArgPred(pred.key, pred.op, operand))
        return Pattern(pat.tool, tuple(preds))

    # -- formulas ----------------------------------------------------------------------------
    def expand(self, node: Formula, temporal: bool, bound: set[str]) -> Formula:
        if isinstance(node, TrueF | FalseF):
            return node
        if isinstance(node, Atom):
            if not temporal:
                raise self.fail(
                    f"event pattern {node.pattern.tool}(...) must appear inside "
                    "ONCE / HISTORICALLY / PREV / SINCE / COUNT"
                )
            if node.pattern.tool in self.parsed.macros:
                raise self.fail(f"{node.pattern.tool!r} is also a macro name")
            return Atom(self.pattern(node.pattern))
        if isinstance(node, Cmp):
            if temporal:
                raise self.fail(
                    "comparisons on rule variables cannot appear inside temporal operators; "
                    'constrain the event argument directly, e.g. send_email(to =~ "*@corp.example")'
                )
            left = self.resolve(node.left, bound)
            right = self.resolve(node.right, bound)
            if isinstance(left, SetLit):
                raise self.fail("the left side of a comparison cannot be a set")
            self.check_op(node.op, right)
            return Cmp(left, node.op, right)
        if isinstance(node, MacroCall):
            return self.expand_macro(node, temporal, bound)
        if isinstance(node, Not):
            return Not(self.expand(node.item, temporal, bound))
        if isinstance(node, And | Or):
            items = tuple(self.expand(i, temporal, bound) for i in node.items)
            return And(items) if isinstance(node, And) else Or(items)
        return self.expand_temporal(node, temporal, bound)

    def expand_macro(self, call: MacroCall, temporal: bool, bound: set[str]) -> Formula:
        if temporal:
            raise self.fail(f"predicate {call.name}(...) cannot be used inside a temporal operator")
        macro = self.parsed.macros.get(call.name)
        if macro is None:
            raise self.fail(f"unknown predicate {call.name!r}")
        if len(call.args) != len(macro.params):
            raise self.fail(
                f"{call.name} takes {len(macro.params)} argument(s), got {len(call.args)}"
            )
        mapping: dict[str, Operand] = {}
        for param, arg in zip(macro.params, call.args, strict=True):
            if not isinstance(arg, Lit | Var):  # pragma: no cover - the parser only emits these
                raise self.fail(f"arguments of {call.name} must be $variables or literals")
            mapping[param] = arg
        return self.expand(_subst(macro.body, mapping), temporal=False, bound=bound)

    def expand_temporal(self, node: Formula, temporal: bool, bound: set[str]) -> Formula:
        is_count = isinstance(node, Count)
        slot = len(self.kinds)
        self.kinds.append("count" if is_count else "rel")  # pre-order slot allocation
        built: TemporalNode
        if isinstance(node, Once | Hist | Prev):
            built = replace(node, item=self.expand(node.item, True, bound), id=slot)
        elif isinstance(node, Since):
            built = replace(
                node,
                left=self.expand(node.left, True, bound),
                right=self.expand(node.right, True, bound),
                id=slot,
            )
        elif isinstance(node, Count):
            if node.n > MAX_COUNT:
                raise self.fail(f"COUNT threshold must be at most {MAX_COUNT}")
            item = self.expand(node.item, True, bound)
            if _collect_vars(item):
                raise self.fail("COUNT(...) cannot mention rule variables")
            built = replace(node, item=item, id=slot)
        else:  # pragma: no cover - parser cannot produce anything else
            raise self.fail(f"unsupported construct {type(node).__name__}")
        if not temporal:  # an outermost temporal formula: becomes a per-step root
            names = _collect_vars(built)
            if len(names) > 1:
                raise self.fail(
                    "an outermost temporal formula may mention at most one rule variable, "
                    f"found {sorted('$' + n for n in names)}"
                )
            var = next(iter(names), None)
            if var is not None and var not in bound:
                raise self.fail(f"variable ${var} is not bound by the rule's trigger pattern")
            built = replace(built, var=var)
            self.roots.append(built)
        return built


def compile_policy(parsed: Parsed) -> Policy:
    """Validate and compile a parsed policy."""
    return _Compiler(parsed).compile()


def load_policy(text: str) -> Policy:
    """Parse and compile policy text. Raises ``PolicyError`` (never returns a partial policy)."""
    return compile_policy(parse(text))


def load_policy_file(path: str | Path) -> Policy:
    """Read a UTF-8 policy file and compile it."""
    return load_policy(Path(path).read_text(encoding="utf-8"))
