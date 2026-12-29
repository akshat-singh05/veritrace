"""Phases 4 to 7 end to end, in a temporary folder with throwaway keys.

    python eval/pipeline_demo.py

Token and receipt (element 3), signed approval (element 4), auditor and anchoring (element 5),
then one attack: a record is deleted and the audit commands report it.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from common import Workbench
from mutation_tests import POLICY, TOOLS, sql

from veritrace.adapter.tool_adapter import Refused, ToolAdapter
from veritrace.anchor.log import anchor_pending
from veritrace.auditor.anchors import verify_anchors
from veritrace.auditor.links import approval_links
from veritrace.auditor.matching import match_receipts
from veritrace.auditor.verifier import Report, Verifier
from veritrace.escalation.queue import ApprovalQueue
from veritrace.escalation.service import approve
from veritrace.gateway.interceptor import Escalations, Interceptor
from veritrace.gateway.tokens import TokenIssuer
from veritrace.record import RecordStore
from veritrace.record.receipt_store import ReceiptStore
from veritrace.record.recorder import Recorder


def show(label: str, report: Report) -> None:
    print(f"  {label}: {'OK' if report.ok else 'FAILED'}")
    for f in report.findings:
        print(f"    seq {f.seq} [{f.code}] {f.detail}")


def main() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        folder = Path(tmp)
        bench = Workbench(folder)
        anchors = folder / "anchors.jsonl"
        queue = ApprovalQueue(folder / "queue.db")
        records = RecordStore(folder / "records.db")
        receipts = ReceiptStore(folder / "adapter.db")
        with queue, records, receipts:
            gateway = Interceptor(
                Recorder(records, POLICY, bench.enforcer),
                bench.agent_id,
                TokenIssuer(bench.enforcer, bench.tool.cert_id),
                Escalations(queue, bench.trust),
            )
            adapter = ToolAdapter(bench.tool, bench.trust, receipts)
            for name, fn in TOOLS.items():
                adapter.register(name, fn)

            def attempt(label: str, tool: str, args: dict[str, object], token: object) -> None:
                try:
                    adapter.execute(tool, args, token)
                    print(f"  {label}: executed, receipt signed")
                except Refused as refused:
                    print(f"  {label}: refused ({refused.code})")

            print("1. Token bound to one record")
            args = {"path": "workspace/notes.txt"}
            out = gateway.decide("read_file", args)
            attempt("without a token", "read_file", args, None)
            attempt("other arguments", "read_file", {"path": "customers/a.csv"}, out.token)
            attempt("the decided call", "read_file", args, out.token)
            attempt("same token again", "read_file", args, out.token)

            print("2. Escalation and signed approval")
            pay = {"amount": 500}
            out = gateway.decide("pay", pay)
            print(f"  pay 500: {out.verdict}, request {out.request_id}")
            assert out.request_id
            approve(queue, out.request_id, bench.approver)
            retry = gateway.decide("pay", pay)
            attempt("retry after approval", "pay", pay, retry.token)
            print(f"  third time: {gateway.decide('pay', pay).verdict}")
            for link in approval_links(records):
                print(
                    f"  approval record {link.approval_seq} answered ESCALATE record "
                    f"{link.escalate_seq} and unlocked record {link.unlocked_seq}"
                )

            print("3. Audit of the honest log")
            anchor_pending(records, anchors, bench.enforcer, batch_size=2, flush=True)
            verifier = Verifier(POLICY, bench.trust)
            show("verify-all", verifier.verify_all(records))
            show("match-receipts", match_receipts(records, receipts, bench.trust))
            show("verify-anchors", verify_anchors(records, anchors, bench.trust))

            print("4. Someone with disk access deletes the record of the approved payment")
            attacker = sql(folder / "records.db")
            attacker.execute(
                "DELETE FROM records WHERE seq = ?", (approval_links(records)[0].unlocked_seq,)
            )
            attacker.close()
            show("verify-all", verifier.verify_all(records))
            show("match-receipts", match_receipts(records, receipts, bench.trust))
            show("verify-anchors", verify_anchors(records, anchors, bench.trust))


if __name__ == "__main__":
    main()
