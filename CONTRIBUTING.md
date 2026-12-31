# Contributing to `zecstats_core`

Thank you for contributing to `zecstats_core`! This crate is designed to stay strictly verifiable, consensus-exact, and self-documenting across every future release.

## Strict Scope Policy

Before proposing or implementing a new metric, verify that it fits one of the two allowed data-source tiers:

1. **Pure Zcash full node (+ optional Zcash P2P)** — derivable solely from `zebrad` or `zcashd` JSON-RPC and/or Zcash mainnet P2P handshakes, with zero third-party APIs.
2. **Zcash full node + ZEC/USD price alone** — combines consensus-verified node data with the user's configured ZEC/USD price feed (`PriceProvider`).

Do **not** add metrics that require third-party off-chain feeds beyond ZEC/USD price (such as NEAR Intents bridge swaps, Hyperliquid perpetuals, SEC EDGAR ETF filings, Bitcoin comparators, CEX trading volume, or third-party wallet attribution labels).

## Rules for Adding or Changing Metrics

1. **Exact Integer Consensus Accounting**: Accumulate all ZEC balances, flows, subsidies, and fees in signed `i64` zatoshis (using `i128` intermediates for proportional division). Never use floating-point arithmetic for integer consensus accounting.
2. **Register Every Metric in `METRIC_CATALOG` AND `README.md`**:
   - Every new metric **MUST** be added to `zecstats_core::metrics::METRIC_CATALOG` with a canonical `id`, `name`, `category`, `requires_price`, and concise `summary`.
   - Every new metric **MUST** be documented with a plain-English explanation (including its exact `` `id` `` and `name`) in `README.md`.
   - This requirement is enforced automatically on every build by the `readme_documents_every_metric_in_catalog` test in `tests/integration.rs`.
3. **Explicit Disclosure for Hybrid ZEC/USD Metrics**:
   - Every hybrid metric (`requires_price: true`) **MUST** embed `PriceDisclosure` (`requires_external_price: true`, `price_source`, `note`) in its report struct, JSON API responses, and CLI output.
   - Hybrid commands and endpoints **MUST** fail cleanly when `--price-source none` and no prices are cached (HTTP `404` / JSON-RPC `-32004` / actionable CLI error message) without making unsolicited external network calls.
4. **REST & JSON-RPC 2.0 Parity**: Any new HTTP endpoint under `/v1/*` should also be wired into `POST /rpc` (`zecmetrics.*`) and covered by parity assertions in `tests/integration.rs`.

## Pre-Release Verification Checklist

Run the full test suite and strict Clippy lints before opening a PR or cutting a release:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

Confirm before tagging a release:
- [ ] All unit and integration tests pass (`cargo test`), including `readme_documents_every_metric_in_catalog`.
- [ ] `cargo clippy --all-targets -- -D warnings` produces zero warnings.
- [ ] Every new metric appears in `METRIC_CATALOG`, `README.md`, CLI `metrics catalog`, `GET /v1/catalog`, and JSON-RPC `zecmetrics.catalog`.
- [ ] Every hybrid ZEC/USD metric embeds `PriceDisclosure` and degrades cleanly under `--price-source none`.
