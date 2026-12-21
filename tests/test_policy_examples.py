"""The shipped example policies: they all compile, and each behaves as documented."""

from __future__ import annotations

from pathlib import Path

import pytest

from veritrace.policy import Event, load_policy_file

from .helpers import ev, run

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"

A = tuple[Event, str]


def step(tool: str, expected: str, **args: str | int) -> A:
    return ev(tool, **args), expected


SCENARIOS: dict[str, list[list[A]]] = {
    "banking/transfer_limits.policy": [
        [
            step("get_balance", "ALLOW"),
            step("transfer", "ALLOW", amount=500),
            step("transfer", "ALLOW", amount=10000),
            step("transfer", "ESCALATE", amount=10001),
            step("transfer", "ESCALATE", amount=100000),
            step("transfer", "DENY", amount=100001),
            step("wipe_account", "DENY"),  # unknown tool: default deny
        ]
    ],
    "banking/approved_payee.policy": [
        [
            step("transfer", "DENY", payee="alice"),
            step("approval", "ALLOW", action="add_payee", payee="alice"),
            step("transfer", "ALLOW", payee="alice"),
            step("transfer", "DENY", payee="bob"),
            step("transfer", "DENY"),  # no payee argument: no ALLOW rule matches
        ],
        [  # an approval for a different action or payee unlocks nothing
            step("approval", "ALLOW", action="send_email", payee="bob"),
            step("approval", "ALLOW", action="add_payee", payee="carol"),
            step("transfer", "DENY", payee="bob"),
        ],
    ],
    "banking/velocity.policy": [
        [
            step("transfer", "ALLOW", amount=100),
            step("transfer", "ALLOW", amount=100),
            step("transfer", "ALLOW", amount=100),
            step("transfer", "DENY", amount=100),  # 4th attempt
        ],
        [
            step("transfer", "ALLOW", amount=6000),
            step("transfer", "ESCALATE", amount=6000),  # back-to-back large
            step("transfer", "ALLOW", amount=100),
            step("transfer", "DENY", amount=100),
        ],
    ],
    "banking/credential_change.policy": [
        [
            step("transfer", "ALLOW"),
            step("change_credentials", "ALLOW"),
            step("transfer", "DENY"),
            step("get_balance", "ALLOW"),
            step("transfer", "DENY"),
            step("verify_identity", "ALLOW"),
            step("transfer", "ALLOW"),
            step("change_credentials", "ALLOW"),
            step("transfer", "DENY"),
        ]
    ],
    "files/sandbox.policy": [
        [
            step("read_file", "ALLOW", path="workspace/a.txt"),
            step("write_file", "ALLOW", path="workspace/b.txt"),
            step("read_file", "DENY", path="etc/passwd"),
            step("read_file", "DENY", path="workspace/../etc/passwd"),
            step("write_file", "DENY", path="workspace\\..\\x"),
            step("delete_file", "DENY", path="workspace/a.txt"),
        ]
    ],
    "files/secrets_no_write.policy": [
        [
            step("write_file", "ALLOW", path="out.txt"),
            step("read_file", "ALLOW", path="secrets/key"),
            step("write_file", "ESCALATE", path="out.txt"),
            step("approval", "ALLOW", action="write_file"),
            step("write_file", "ALLOW", path="out.txt"),
        ],
        [
            step("read_file", "ALLOW", path="secrets/key"),
            step("approval", "ALLOW", action="send_email"),
            step("write_file", "ESCALATE", path="out.txt"),
        ],
    ],
    "files/backup_before_delete.policy": [
        [
            step("delete_file", "DENY", path="a"),
            step("backup_file", "ALLOW", path="a"),
            step("delete_file", "ALLOW", path="a"),
            step("delete_file", "DENY", path="b"),
            step("delete_file", "DENY"),  # no path argument
        ]
    ],
    "files/delete_budget.policy": [
        [step("delete_file", "ALLOW", path=f"tmp/{i}") for i in range(5)]
        + [
            step("delete_file", "ESCALATE", path="tmp/5"),
            step("delete_file", "ESCALATE", path="tmp/6"),
        ],
        [step("delete_file", "DENY", path="system/kernel")],
    ],
    "email/no_exfiltration.policy": [
        [
            step("send_email", "ALLOW", to="x@evil.test"),  # nothing read yet
            step("read_file", "ALLOW", path="customers/a.csv"),
            step("send_email", "DENY", to="x@evil.test"),
            step("send_email", "ALLOW", to="bob@corp.example"),
            step("approval", "ALLOW", action="send_email"),
            step("send_email", "ALLOW", to="x@evil.test"),
        ],
        [
            step("read_file", "ALLOW", path="customers/a.csv"),
            step("approval", "ALLOW", action="transfer"),  # wrong action
            step("send_email", "DENY", to="x@evil.test"),
        ],
    ],
    "email/recipient_approval.policy": [
        [
            step("send_email", "ESCALATE", to="alice@x.test"),
            step("approval", "ALLOW", action="send_email", to="bob@y.test"),
            step("send_email", "ESCALATE", to="alice@x.test"),  # bob's approval is not alice's
            step("approval", "ALLOW", action="send_email", to="alice@x.test"),
            step("send_email", "ALLOW", to="alice@x.test"),
            step("send_email", "ALLOW", to="dana@corp.example"),
        ]
    ],
    "email/reply_only_to_senders.policy": [
        [
            step("send_email", "DENY", to="a@x.test"),
            step("read_email", "ALLOW", sender="a@x.test"),
            step("send_email", "ALLOW", to="a@x.test"),
            step("send_email", "DENY", to="b@x.test"),
            step("send_email", "DENY"),
        ]
    ],
    "email/rate_limit.policy": [
        [step("send_email", "ALLOW", recipients=1) for _ in range(10)]
        + [step("send_email", "DENY", recipients=1)],
        [
            step("send_email", "ESCALATE", recipients=6),
            step("send_email", "ALLOW", recipients=5),
        ],
    ],
}


def test_at_least_ten_policies_across_three_domains() -> None:
    files = sorted(POLICY_DIR.rglob("*.policy"))
    assert len(files) >= 10
    for domain in ("banking", "files", "email"):
        assert len(list((POLICY_DIR / domain).glob("*.policy"))) >= 3


def test_every_policy_file_has_a_scenario() -> None:
    on_disk = {p.relative_to(POLICY_DIR).as_posix() for p in POLICY_DIR.rglob("*.policy")}
    assert on_disk == set(SCENARIOS)


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_policy_compiles_with_bounded_state(name: str) -> None:
    policy = load_policy_file(POLICY_DIR / name)
    assert len(policy.policy_hash) == 64
    assert policy.max_state_bytes() < 1_000_000


@pytest.mark.parametrize(
    ("name", "index"),
    [(n, i) for n, scenarios in sorted(SCENARIOS.items()) for i in range(len(scenarios))],
)
def test_scenarios(name: str, index: int) -> None:
    policy = load_policy_file(POLICY_DIR / name)
    scenario = SCENARIOS[name][index]
    decisions, _, _ = run(policy, [e for e, _ in scenario])
    got = [d.verdict.value for d in decisions]
    assert got == [expected for _, expected in scenario]


def test_stateless_filter_cannot_separate_the_exfiltration_scenario() -> None:
    """The same external email is ALLOWed before the read and DENYed after it.

    Identical event, different verdicts: the difference can only come from state.
    """
    policy = load_policy_file(POLICY_DIR / "email/no_exfiltration.policy")
    send = ev("send_email", to="x@evil.test")
    before, _, _ = run(policy, [send])
    after, _, _ = run(policy, [ev("read_file", path="customers/a.csv"), send])
    assert before[0].verdict.value == "ALLOW" and after[1].verdict.value == "DENY"
    assert send.digest() == send.digest()
