"""Which approval unlocked which action (element 4), read from the chain alone.

Role in the invention: an approval record names the ESCALATE record it answers and the call it
approves; the action it unlocked is the first later allowed record of exactly that call.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from veritrace.canon import sha256_hex
from veritrace.record.store import RecordStore


@dataclass(frozen=True)
class ApprovalLink:
    approval_seq: int
    escalate_seq: int | None
    unlocked_seq: int | None


def approval_links(store: RecordStore) -> list[ApprovalLink]:
    """One entry per call approval. Run ``verify_all`` first: this only follows the links."""
    escalated: dict[str, int] = {}
    waiting: dict[str, int] = {}  # call digest -> index into links
    links: list[ApprovalLink] = []
    for row in store.iter_rows():
        record = json.loads(row.record_bytes)
        event = json.loads(row.event_bytes)
        args = event.get("args", {})
        if event.get("kind") == "approval":
            if "call" in args:
                waiting[args["call"]] = len(links)
                links.append(ApprovalLink(row.seq, escalated.get(args.get("request")), None))
        elif record["verdict"] == "ESCALATE":
            escalated[sha256_hex(row.record_bytes)] = row.seq
        elif record["verdict"] == "ALLOW" and record["event_digest"] in waiting:
            i = waiting.pop(record["event_digest"])
            links[i] = ApprovalLink(links[i].approval_seq, links[i].escalate_seq, row.seq)
    return links
