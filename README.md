# Bridge Transfer Tracker v0.1.0

A Python 3.10+ read-only tracker for the Acki Nacki bridge **v0.10.0**,
from Shellnet to Arbitrum Sepolia (chain ID 421614). It does not sign,
broadcast, retry withdrawals, generate proofs, or access Mainnet.

    python3 tracker.py <shellnet-origin-multisig-transaction-hash>

This follows the exact outgoing message from the origin transaction to the
pinned eccBridge account, then its consuming transaction, then the
unique matching external-out message. It records both transaction IDs,
the message ID, reported block hash and SHA-256 of the message BOC.
A candidate is not a decoded burn: the marker and BOC header do not prove
the payload's event type, amount or finality. A null result is "not
observed", not evidence of failure. Multiple matches are inconclusive.

## Optional payout evidence

To go beyond the Shellnet candidate, supply an independently obtained
binding from the reviewed bridge witness/public inputs, tying the exact
origin TX, consuming TX, message, block and raw BOC digest to the actual
Circuit 4 nullifier. The binding is this tool's interchange format, not a
claim that the bridge exposes that JSON. The checker cannot derive or
authenticate the statement from a bare transaction hash. Do not copy
values from a payout log into a binding to "confirm" that same payout.
Keep the expected binding SHA-256 in a separate trusted record.

Binding fields (schema 1): chain_id (421614), dst_bridge (the v0.10.0
deployment), source_tx, bridge_tx, withdrawal_message, block_hash,
boc_sha256, nullifier (a 32-byte hex word), recipient (a 20-byte EVM
address), token_id (1 for NACKL, 3 for USDC), and amount_raw (a positive
decimal string in the token's smallest units).

    python3 tracker.py <source-hash> --binding binding.json \
      --binding-sha256 <trusted-hash> --payout-tx <arb-sepolia-tx-hash>

Instead of --payout-tx, use --payout-range START_BLOCK END_BLOCK to
issue one bounded log lookup (at most 256 blocks) restricted to the
pinned bridge, event signature and supplied nullifier. Then the tool
independently fetches the receipt. An empty range says nothing about
earlier/later payouts. No broad scanning or alternate endpoints.

The receipt must succeed and the log must match the bridge, event
signature, nullifier, recipient, token and amount. The tracker checks for
a matching canonical block response and reports whether the RPC's
finalized block height includes it. A match is conditional on the supplied
binding and on the providers' reports, not a proof verification. The
reported Sepolia explorer link is provided for a matched event receipt.

## Sources and test

- [Pinned bridge deployment](https://github.com/gosh-sh/bridge/tree/v0.10.0#the-current-deployment).
- [Official transaction/message walk](https://github.com/gosh-sh/bridge/blob/v0.10.0/crates/bridge-relayer-daemon/src/withdraw_e2e/capture.rs).
- [EVM event and public inputs documentation](https://github.com/gosh-sh/bridge/blob/v0.10.0/docs/EVM-contracts-spec.md).
- [Official nullifier extraction from a witness](https://github.com/gosh-sh/bridge/blob/v0.10.0/crates/bridge-relayer-daemon/src/withdraw_claimer.rs).

    python3 -m unittest discover -s tests -v

Synthetic loopback fixtures exercise successful/failed attribution,
partial and ambiguous Shellnet traces, exact log comparisons, unfinalized
and noncanonical responses and refusal on Mainnet. The public RPC only
answered a chain-ID read (421614); no full live withdrawal was traced.
