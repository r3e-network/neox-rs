#!/usr/bin/env python3
"""Gate a running one-Reth/six-Geth Neo X validator network across a DKG epoch."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass


KEY_MANAGEMENT_ADDRESS = "0x1212000000000000000000000000000000000008"
ROUND_NUMBER_CALL = "0x4e2786fb"
AGGREGATED_COMMITMENTS_CALL = "0x8f560076"
AGGREGATED_COMMITMENT_BYTES = 128
DKG_REPLACEMENTS_METRIC = "reth_neox_dkg_replacements_total"
DKG_PROVER_ATTEMPTS_METRIC = "reth_neox_dkg_prover_attempts_total"
DKG_PROVER_DURATION_SUM_METRIC = "reth_neox_dkg_prover_duration_seconds_sum"
DKG_PROVER_DURATION_COUNT_METRIC = "reth_neox_dkg_prover_duration_seconds_count"
DBFT_VIEW_CHANGES_METRIC = "reth_neox_sync_dbft_view_changes_total"
BLOCK_FIELDS = (
    "hash",
    "parentHash",
    "stateRoot",
    "transactionsRoot",
    "receiptsRoot",
    "number",
)


class GateFailure(RuntimeError):
    """A transport, protocol, or cross-client compatibility failure."""


class RpcFailure(GateFailure):
    """A transient JSON-RPC transport or endpoint failure."""


class RpcClient:
    def __init__(self, name: str, url: str, timeout: float) -> None:
        self.name = name
        self.url = url
        self.timeout = timeout
        self.request_id = 0

    def call(self, method: str, params: list[object] | None = None) -> object:
        self.request_id += 1
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": self.request_id,
                "method": method,
                "params": params or [],
            }
        ).encode()
        request = urllib.request.Request(
            self.url,
            data=payload,
            headers={
                "content-type": "application/json",
                "user-agent": "neox-mixed-dkg-e2e/1",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.load(response)
        except (
            urllib.error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            OSError,
        ) as error:
            raise RpcFailure(f"{self.name} {method}: {error}") from error
        if not isinstance(body, dict):
            raise RpcFailure(f"{self.name} {method}: non-object JSON-RPC response")
        if "error" in body:
            raise RpcFailure(f"{self.name} {method}: {body['error']}")
        if "result" not in body:
            raise RpcFailure(f"{self.name} {method}: missing result")
        return body["result"]

    def quantity(self, method: str, params: list[object] | None = None) -> int:
        return decode_quantity(self.call(method, params), f"{self.name} {method}")

    def contract_call(self, data: str, block_hash: str) -> str:
        value = self.call(
            "eth_call",
            [
                {"to": KEY_MANAGEMENT_ADDRESS, "data": data},
                {"blockHash": block_hash, "requireCanonical": True},
            ],
        )
        if not isinstance(value, str):
            raise GateFailure(f"{self.name} eth_call: expected hex result, got {value!r}")
        return value


def read_prometheus_counter(url: str, metric: str, timeout: float) -> float:
    """Read one unlabeled or labeled Prometheus counter from a metrics endpoint."""

    request = urllib.request.Request(
        url,
        headers={"accept": "text/plain; version=0.0.4", "user-agent": "neox-mixed-dkg-e2e/1"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, UnicodeDecodeError, OSError) as error:
        raise RpcFailure(f"metrics {url}: {error}") from error

    value = None
    for line in payload.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name = line.split("{", 1)[0].split(None, 1)[0]
        if name != metric:
            continue
        fields = line.rsplit(None, 1)
        if len(fields) != 2:
            raise GateFailure(f"metrics {url}: malformed {metric} sample")
        try:
            value = float(fields[1])
        except ValueError as error:
            raise GateFailure(f"metrics {url}: invalid {metric} value") from error
        if not math.isfinite(value) or value < 0:
            raise GateFailure(f"metrics {url}: invalid {metric} value {value!r}")
        break
    if value is None:
        raise GateFailure(f"metrics {url}: missing {metric}")
    return value


@dataclass(frozen=True)
class NodeSnapshot:
    name: str
    chain_id: int
    head: int
    peers: int


def decode_quantity(value: object, context: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", value):
        raise GateFailure(f"{context}: expected hex quantity, got {value!r}")
    return int(value, 16)


def decode_abi_uint256(value: str, context: str) -> int:
    encoded = decode_hex(value, context)
    if len(encoded) != 32:
        raise GateFailure(f"{context}: uint256 response is {len(encoded)} bytes, expected 32")
    return int.from_bytes(encoded, "big")


def decode_abi_bytes(value: str, context: str) -> bytes:
    encoded = decode_hex(value, context)
    if len(encoded) < 64 or len(encoded) % 32 != 0:
        raise GateFailure(f"{context}: malformed dynamic-bytes response length {len(encoded)}")
    offset = int.from_bytes(encoded[:32], "big")
    if offset != 32:
        raise GateFailure(f"{context}: dynamic-bytes offset is {offset}, expected 32")
    length = int.from_bytes(encoded[32:64], "big")
    padded_length = ((length + 31) // 32) * 32
    if len(encoded) != 64 + padded_length:
        raise GateFailure(
            f"{context}: encoded length {len(encoded)} does not match payload length {length}"
        )
    if any(encoded[64 + length :]):
        raise GateFailure(f"{context}: nonzero dynamic-bytes padding")
    return encoded[64 : 64 + length]


def decode_hex(value: str, context: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]*", value):
        raise GateFailure(f"{context}: expected 0x-prefixed hex")
    try:
        return bytes.fromhex(value[2:])
    except ValueError as error:
        raise GateFailure(f"{context}: invalid hex") from error


def verify_round(clients: list[RpcClient], block_hash: str) -> int:
    """Read the same canonical state on every client even when their tips differ."""

    rounds = parallel_map(
        clients,
        lambda client: decode_abi_uint256(
            client.contract_call(ROUND_NUMBER_CALL, block_hash), f"{client.name} round"
        ),
    )
    if len(set(rounds.values())) != 1:
        raise GateFailure(f"DKG round diverges at block {block_hash}: {rounds}")
    return rounds[clients[0].name]


def verify_aggregate_commitment(
    clients: list[RpcClient], round_value: int, block_hash: str
) -> str:
    """Require the same deployed commitment at the block used for the round read."""

    call_data = f"{AGGREGATED_COMMITMENTS_CALL}{round_value:064x}"
    commitments = parallel_map(
        clients,
        lambda client: decode_abi_bytes(
            client.contract_call(call_data, block_hash),
            f"{client.name} aggregate commitment round {round_value}",
        ),
    )
    reference = commitments[clients[0].name]
    if len(reference) != AGGREGATED_COMMITMENT_BYTES:
        raise GateFailure(
            f"round {round_value} aggregate commitment is {len(reference)} bytes, "
            f"expected {AGGREGATED_COMMITMENT_BYTES}"
        )
    for name, commitment in commitments.items():
        if commitment != reference:
            raise GateFailure(f"{name}: aggregate commitment differs at round {round_value}")
    return hashlib.sha256(reference).hexdigest()


def snapshot(client: RpcClient) -> NodeSnapshot:
    return NodeSnapshot(
        name=client.name,
        chain_id=client.quantity("eth_chainId"),
        head=client.quantity("eth_blockNumber"),
        peers=client.quantity("net_peerCount"),
    )


def parallel_map(clients: list[RpcClient], operation):
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(clients)) as executor:
        futures = {executor.submit(operation, client): client for client in clients}
        for future in concurrent.futures.as_completed(futures):
            client = futures[future]
            try:
                results[client.name] = future.result()
            except GateFailure:
                raise
            except Exception as error:  # pragma: no cover - defensive wrapper
                raise GateFailure(f"{client.name}: {error}") from error
    return results


def read_block(client: RpcClient, height: int) -> dict[str, object]:
    block = client.call("eth_getBlockByNumber", [hex(height), False])
    if not isinstance(block, dict):
        raise GateFailure(f"{client.name}: block {height} is unavailable")
    return block


def verify_blocks(clients: list[RpcClient], height: int) -> tuple[str, str]:
    """Return the agreed hash and parent after validating the exact requested block."""

    blocks = parallel_map(clients, lambda client: read_block(client, height))
    reference_name = clients[0].name
    reference = blocks[reference_name]
    for name, block in blocks.items():
        for field in BLOCK_FIELDS:
            value = block.get(field)
            context = f"{name} block {height} field {field}"
            if field == "number":
                if decode_quantity(value, context) != height:
                    raise GateFailure(f"{context}: wrong height {value!r}")
            elif (
                not isinstance(value, str)
                or len(value) != 66
                or len(decode_hex(value, context)) != 32
            ):
                raise GateFailure(f"{context}: expected a 32-byte hash")
            if value != reference.get(field):
                raise GateFailure(
                    f"block {height} field {field} diverges: "
                    f"{reference_name}={reference.get(field)!r}, {name}={value!r}"
                )
    return reference["hash"], reference["parentHash"]


def verify_chain_progress(
    clients: list[RpcClient],
    height: int,
    previous_height: int,
    previous_hash: str,
    allow_reorgs: bool,
) -> tuple[str, bool]:
    """Check roots and parent links in one pass over newly observed heights."""

    if height == previous_height:
        head, _ = verify_blocks(clients, height)
        if head != previous_hash and not allow_reorgs:
            raise GateFailure(f"canonical head continuity changed at height {height}")
        return head, head != previous_hash

    reorg = False
    expected_parent = previous_hash
    for candidate in range(previous_height + 1, height + 1):
        head, parent = verify_blocks(clients, candidate)
        if parent != expected_parent:
            # Only a replacement of the saved anchor can start a new segment.
            # A broken link within this poll never proves convergence.
            valid_replacement = False
            if allow_reorgs and candidate == previous_height + 1:
                replacement, _ = verify_blocks(clients, previous_height)
                valid_replacement = replacement == parent
            if not valid_replacement:
                raise GateFailure(
                    f"canonical head continuity changed at height {candidate}: "
                    f"expected parent {expected_parent}, observed {parent}"
                )
            reorg = True
        expected_parent = head
    return expected_parent, reorg


def validate_snapshots(
    snapshots: dict[str, NodeSnapshot],
    expected_chain_id: int,
    minimum_peers: int,
    max_height_skew: int,
) -> int:
    for current in snapshots.values():
        if current.chain_id != expected_chain_id:
            raise GateFailure(
                f"{current.name}: chain ID {current.chain_id} differs from {expected_chain_id}"
            )
        if current.peers < minimum_peers:
            raise GateFailure(
                f"{current.name}: peer count {current.peers} is below {minimum_peers}"
            )
    heads = [current.head for current in snapshots.values()]
    if max(heads) - min(heads) > max_height_skew:
        raise GateFailure(
            f"height skew {max(heads) - min(heads)} exceeds {max_height_skew}: {heads}"
        )
    return min(heads)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reth", required=True, help="JSON-RPC URL of the Reth validator")
    parser.add_argument(
        "--geth",
        action="append",
        default=[],
        help="JSON-RPC URL of a Geth validator; repeat once per validator",
    )
    parser.add_argument(
        "--expected-geth",
        type=int,
        default=6,
        help="required Geth validator count (default: 6)",
    )
    parser.add_argument("--minimum-blocks", type=int, default=3)
    parser.add_argument("--gate-timeout", type=float, default=3600.0)
    parser.add_argument("--poll-interval", type=float, default=2.0)
    parser.add_argument("--rpc-timeout", type=float, default=10.0)
    parser.add_argument(
        "--reth-metrics",
        help="Prometheus endpoint for the Reth validator, used for lifecycle counters",
    )
    parser.add_argument("--minimum-peers", type=int, default=1)
    parser.add_argument("--max-height-skew", type=int, default=3)
    parser.add_argument(
        "--max-transient-errors",
        type=int,
        default=30,
        help="RPC poll failures tolerated while nodes are intentionally restarted",
    )
    parser.add_argument(
        "--no-round-advance",
        action="store_true",
        help="only verify mixed-client block agreement; skip the DKG epoch requirement",
    )
    parser.add_argument(
        "--allow-reorgs",
        action="store_true",
        help="record a converged canonical reorganization instead of failing continuity checks",
    )
    parser.add_argument(
        "--require-reorg",
        action="store_true",
        help="require at least one converged canonical reorganization during the gate",
    )
    parser.add_argument(
        "--require-transient-recovery",
        action="store_true",
        help="require at least one tolerated RPC outage, as produced by a restart exercise",
    )
    parser.add_argument(
        "--require-replacements",
        action="store_true",
        help="require the Reth DKG replacement counter to increase during the gate",
    )
    parser.add_argument(
        "--require-view-change",
        action="store_true",
        help="require the Reth dBFT view-change counter to increase during the gate",
    )
    parser.add_argument(
        "--require-prover-attempts",
        action="store_true",
        help="require at least one external DKG prover attempt during the gate",
    )
    parser.add_argument(
        "--min-prover-average-seconds",
        type=float,
        help="require this minimum average duration for prover attempts during the gate",
    )
    return parser.parse_args()


def validate_args(args: argparse.Namespace) -> None:
    if not args.geth:
        raise GateFailure("at least one --geth endpoint is required")
    if len(args.geth) != args.expected_geth:
        raise GateFailure(
            f"expected {args.expected_geth} --geth endpoints, received {len(args.geth)}"
        )
    for name in (
        "expected_geth",
        "minimum_blocks",
        "minimum_peers",
        "max_height_skew",
        "max_transient_errors",
    ):
        if getattr(args, name) < 0:
            raise GateFailure(f"--{name.replace('_', '-')} cannot be negative")
    for name in ("gate_timeout", "poll_interval", "rpc_timeout"):
        value = getattr(args, name)
        if not math.isfinite(value) or value <= 0:
            raise GateFailure(f"--{name.replace('_', '-')} must be positive and finite")
    if (
        args.require_replacements
        or args.require_view_change
        or args.require_prover_attempts
        or args.min_prover_average_seconds is not None
    ) and not args.reth_metrics:
        raise GateFailure("lifecycle counter requirements require --reth-metrics")
    endpoints = [url.rstrip("/") for url in [args.reth, *args.geth]]
    if len(set(endpoints)) != len(endpoints):
        raise GateFailure("each validator must have a distinct RPC endpoint")
    minimum = args.min_prover_average_seconds
    if minimum is not None and (not math.isfinite(minimum) or minimum < 0):
        raise GateFailure("--min-prover-average-seconds must be nonnegative and finite")


def run_gate(args: argparse.Namespace) -> dict[str, object]:
    validate_args(args)
    clients = [RpcClient("reth", args.reth, args.rpc_timeout)] + [
        RpcClient(f"geth-{index}", url, args.rpc_timeout)
        for index, url in enumerate(args.geth, start=1)
    ]
    initial = parallel_map(clients, snapshot)
    expected_chain_id = initial["reth"].chain_id
    initial_height = validate_snapshots(
        initial, expected_chain_id, args.minimum_peers, args.max_height_skew
    )
    initial_hash, _ = verify_blocks(clients, initial_height)
    initial_round = verify_round(clients, initial_hash)
    initial_commitment_digest = None
    if not args.no_round_advance:
        initial_commitment_digest = verify_aggregate_commitment(clients, initial_round, initial_hash)
    initial_replacements = None
    if args.reth_metrics:
        initial_replacements = read_prometheus_counter(
            args.reth_metrics, DKG_REPLACEMENTS_METRIC, args.rpc_timeout
        )
    initial_view_changes = None
    if args.reth_metrics:
        initial_view_changes = read_prometheus_counter(
            args.reth_metrics, DBFT_VIEW_CHANGES_METRIC, args.rpc_timeout
        )
    initial_prover_attempts = None
    initial_prover_duration_sum = None
    initial_prover_duration_count = None
    if args.reth_metrics:
        initial_prover_attempts = read_prometheus_counter(
            args.reth_metrics, DKG_PROVER_ATTEMPTS_METRIC, args.rpc_timeout
        )
        initial_prover_duration_sum = read_prometheus_counter(
            args.reth_metrics, DKG_PROVER_DURATION_SUM_METRIC, args.rpc_timeout
        )
        initial_prover_duration_count = read_prometheus_counter(
            args.reth_metrics, DKG_PROVER_DURATION_COUNT_METRIC, args.rpc_timeout
        )
    target_height = initial_height + args.minimum_blocks
    target_round = initial_round if args.no_round_advance else initial_round + 1
    deadline = time.monotonic() + args.gate_timeout
    highest_common_height = initial_height
    latest_hash = initial_hash
    latest_round = initial_round
    blocks_checked = 1
    reorgs_detected = 0
    transient_errors = 0
    polls = 0

    while time.monotonic() < deadline:
        polls += 1
        try:
            current = parallel_map(clients, snapshot)
            common_height = validate_snapshots(
                current, expected_chain_id, args.minimum_peers, args.max_height_skew
            )
            if common_height >= highest_common_height:
                head, reorg = verify_chain_progress(
                    clients,
                    common_height,
                    highest_common_height,
                    latest_hash,
                    args.allow_reorgs or args.require_reorg,
                )
                final_round = verify_round(clients, head)
                if head == latest_hash and final_round != latest_round:
                    raise GateFailure(f"DKG round changed at unchanged block {head}")
                if not reorg and final_round < latest_round:
                    raise GateFailure(f"DKG round regressed at height {common_height}")
                ready = common_height >= target_height and final_round >= target_round
                commitment_digest = None
                if ready and not args.no_round_advance:
                    commitment_digest = verify_aggregate_commitment(clients, final_round, head)

                # Commit the poll atomically. A retry after an RPC outage must not
                # count the partially checked range or an unconfirmed reorg twice.
                blocks_checked += common_height - highest_common_height
                highest_common_height = common_height
                latest_hash = head
                latest_round = final_round
                reorgs_detected += int(reorg)
                if ready:
                    break
        except RpcFailure:
            transient_errors += 1
            if transient_errors > args.max_transient_errors:
                raise
        time.sleep(args.poll_interval)
    else:
        raise GateFailure(
            f"gate deadline expired at height {highest_common_height}, "
            f"target height {target_height}, target DKG round {target_round}"
        )

    if args.require_reorg and reorgs_detected == 0:
        raise GateFailure("gate completed without the required canonical reorganization")
    if args.require_transient_recovery and transient_errors == 0:
        raise GateFailure("gate completed without the required transient RPC recovery")

    final_replacements = None
    if args.reth_metrics:
        final_replacements = read_prometheus_counter(
            args.reth_metrics, DKG_REPLACEMENTS_METRIC, args.rpc_timeout
        )
    if args.require_replacements and final_replacements <= initial_replacements:
        raise GateFailure("gate completed without the required DKG transaction replacement")

    final_view_changes = None
    if args.reth_metrics:
        final_view_changes = read_prometheus_counter(
            args.reth_metrics, DBFT_VIEW_CHANGES_METRIC, args.rpc_timeout
        )
    if args.require_view_change and final_view_changes <= initial_view_changes:
        raise GateFailure("gate completed without the required dBFT view change")

    final_prover_attempts = None
    final_prover_duration_sum = None
    final_prover_duration_count = None
    if args.reth_metrics:
        final_prover_attempts = read_prometheus_counter(
            args.reth_metrics, DKG_PROVER_ATTEMPTS_METRIC, args.rpc_timeout
        )
        final_prover_duration_sum = read_prometheus_counter(
            args.reth_metrics, DKG_PROVER_DURATION_SUM_METRIC, args.rpc_timeout
        )
        final_prover_duration_count = read_prometheus_counter(
            args.reth_metrics, DKG_PROVER_DURATION_COUNT_METRIC, args.rpc_timeout
        )
    prover_attempt_delta = None
    prover_average_duration = None
    if final_prover_attempts is not None:
        prover_attempt_delta = final_prover_attempts - initial_prover_attempts
        duration_count_delta = final_prover_duration_count - initial_prover_duration_count
        duration_sum_delta = final_prover_duration_sum - initial_prover_duration_sum
        if duration_count_delta > 0:
            prover_average_duration = duration_sum_delta / duration_count_delta
    if args.require_prover_attempts and prover_attempt_delta <= 0:
        raise GateFailure("gate completed without the required DKG prover attempt")
    if (
        args.min_prover_average_seconds is not None
        and (prover_average_duration is None or prover_average_duration < args.min_prover_average_seconds)
    ):
        raise GateFailure(
            "gate completed below the required DKG prover average duration: "
            f"{prover_average_duration!r} < {args.min_prover_average_seconds}"
        )

    return {
        "status": "ok",
        "clients": len(clients),
        "geth_validators": len(args.geth),
        "chain_id": expected_chain_id,
        "initial_height": initial_height,
        "initial_common_block_hash": initial_hash,
        "final_height": highest_common_height,
        "initial_round": initial_round,
        "final_round": final_round,
        "initial_aggregate_commitment_sha256": initial_commitment_digest,
        "initial_dkg_replacements": initial_replacements,
        "final_dkg_replacements": final_replacements,
        "initial_dbft_view_changes": initial_view_changes,
        "final_dbft_view_changes": final_view_changes,
        "dkg_prover_attempts": prover_attempt_delta,
        "dkg_prover_average_duration_seconds": prover_average_duration,
        "latest_common_block_hash": latest_hash,
        "blocks_checked": blocks_checked,
        "aggregate_commitment_sha256": commitment_digest,
        "reorgs_detected": reorgs_detected,
        "polls": polls,
        "transient_rpc_errors": transient_errors,
    }


def main() -> int:
    args = parse_args()
    try:
        report = run_gate(args)
    except GateFailure as error:
        print(json.dumps({"status": "error", "error": str(error)}, indent=2))
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
