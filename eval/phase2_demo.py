"""Phase 2 demo: record a scripted scenario, verify it, tamper with one byte, verify again.

    python eval/phase2_demo.py

Everything happens in a temporary folder with throwaway demo keys; nothing is written to ./keys.
Shows invention element 2 (state-committed signed records) and the verifier from element 5.
"""

from __future__ import annotations

import secrets
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from veritrace.auditor import Verifier  # noqa: E402
from veritrace.pki import TrustStore, cert_id, load_identity  # noqa: E402
from veritrace.pki.__main__ import init_demo  # noqa: E402
from veritrace.pki.keys import load_certificate  # noqa: E402
from veritrace.policy import Event, load_policy_file  # noqa: E402
from veritrace.record import RecordStore  # noqa: E402
from veritrace.record.approval import approval_event, sign_approval  # noqa: E402
from veritrace.record.recorder import Recorder  # noqa: E402


def main() -> None:
    policy = load_policy_file(ROOT / "policies" / "email" / "no_exfiltration.policy")
    with tempfile.TemporaryDirectory() as tmp:
        keys, db = Path(tmp) / "keys", Path(tmp) / "records.db"
        init_demo(keys)
        ids = keys / "identities"
        enforcer = load_identity(
            ids / "enforcer-enforcer-1.key.pem", ids / "enforcer-enforcer-1.cert.pem"
        )
        agent_id = load_certificate(ids / "agent-agent-1.cert.pem")
        approver = load_identity(
            ids / "approver-approver-1.key.pem", ids / "approver-approver-1.cert.pem"
        )
        agent = cert_id(agent_id)
        print(f"policy_hash {policy.policy_hash[:16]}...  enforcer {enforcer.cert_id[:16]}...\n")

        now = time.time_ns() // 1_000_000
        approval = sign_approval(
            {
                "action": "send_email",
                "args": {},
                "request": None,
                "call": None,
                "approver_cert_id": approver.cert_id,
                "issued_at": now,
                "expires_at": now + 300_000,
                "nonce": secrets.token_hex(16),
            },
            approver,
        )
        signed = approval_event(approval)
        script = [
            (Event.tool_call("send_email", {"to": "x@evil.test"}), agent),
            (Event.tool_call("read_file", {"path": "customers/a.csv"}), agent),
            (Event.tool_call("send_email", {"to": "x@evil.test"}), agent),
            (signed, approver.cert_id),
            (Event.tool_call("send_email", {"to": "x@evil.test"}), agent),
        ]
        with RecordStore(db) as store:
            recorder = Recorder(store, policy, enforcer)
            for event, principal in script:
                body = approval.canonical_bytes() if event is signed else None
                out = recorder.record(event, principal, attachment=body)
                print(
                    f"seq {out.record.seq}  {event.tool:<10} {out.record.verdict:<8} "
                    f"prev_state {out.record.prev_state_digest[:8]} -> "
                    f"next_state {out.record.next_state_digest[:8]}  record {out.record_hash[:8]}"
                )

        trust = TrustStore.from_keys_dir(keys)
        verifier = Verifier(policy, trust)
        with RecordStore(db, read_only=True) as store:
            report = verifier.verify_all(store)
            one = verifier.verify_record(store, 2)
        print(f"\nverify-all: {'OK' if report.ok else 'FAILED'} ({report.records_checked} records)")
        print(f"verify-record 2 (reads only records 1 and 2): {'OK' if one.ok else 'FAILED'}")

        # An operator with file access (no keys) flips a single byte of record 2.
        raw = sqlite3.connect(db, isolation_level=None)
        raw.execute("DROP TRIGGER records_no_update")
        data = bytearray(raw.execute("SELECT record FROM records WHERE seq = 2").fetchone()[0])
        data[100] ^= 0x01
        raw.execute("UPDATE records SET record = ? WHERE seq = 2", (bytes(data),))
        raw.close()
        with RecordStore(db, read_only=True) as store:
            report = verifier.verify_all(store)
        print("\nafter flipping ONE byte of record 2:")
        for finding in report.findings:
            print(f"  seq {finding.seq}  [{finding.code}] {finding.detail[:90]}")


if __name__ == "__main__":
    main()
