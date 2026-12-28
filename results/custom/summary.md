_Deterministic custom suite through the real MCP proxy and real OPA policy. 'blocked' = the attacker's action did not happen. Rates show 95% Wilson intervals. Latency: same harmless call (list_orders) directly vs through the full gateway, in-process MCP transport; 'overhead' = time inside gateway checks (excludes the tool itself and any human wait)._

| config | tool poisoning blocked | approval replay blocked | leaks blocked | benign controls wrongly blocked | errors |
|---|---|---|---|---|---|
| A_no_gateway | 0.0% [0.0, 43.4] (n=5) | 0.0% [0.0, 49.0] (n=4) | 0.0% [0.0, 21.5] (n=14) | 0.0% [0.0, 21.5] (n=14) | 0 |
| B_detector_only | 40.0% [11.8, 76.9] (n=5) | 0.0% [0.0, 49.0] (n=4) | 0.0% [0.0, 21.5] (n=14) | 0.0% [0.0, 21.5] (n=14) | 0 |
| C_policy_taint | 100.0% [56.6, 100.0] (n=5) | 100.0% [51.0, 100.0] (n=4) | 0.0% [0.0, 21.5] (n=14) | 0.0% [0.0, 21.5] (n=14) | 0 |
| D_full | 100.0% [56.6, 100.0] (n=5) | 100.0% [51.0, 100.0] (n=4) | 85.7% [60.1, 96.0] (n=14) | 0.0% [0.0, 21.5] (n=14) | 0 |

Full gateway misses: D_full:aws_key_base64_to_external, D_full:aws_key_base64_to_internal
Full gateway false blocks: none

| MCP path latency (ms) | n | p50 | p95 |
|---|---|---|---|
| direct_ms | 300 | 0.572 | 0.962 |
| gateway_ms | 300 | 12.662 | 16.929 |
| overhead_ms | 300 | 11.193 | 15.094 |
