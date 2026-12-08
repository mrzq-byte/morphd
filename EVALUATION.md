# SNI-Morph Quantitative Side-Channel Evaluation

- **Target SNI / Dest**: `www.apple.com` (`www.apple.com:443`)
- **Negotiated ALPN / Tickets**: `h2` / `[279 279 62]`
- **Live SNI TTFB (ms)**: min=8.77, p50=11.34, p90=42.45
- **Target Bootstrap C2S**: `[92 393 31 134 35]`
- **Target Bootstrap S2C**: `[5033 16406 7010 31 16406]`

## Comparison Across Workloads (SSH-Interactive + TLS-in-TLS 180ms + Bulk-8K)

| Transport | Integrity | C2S/S2C Records | KS Dist (C2S / S2C) | W1 Dist (C2S / S2C) | First-Flight MAE | All-Sig Leak | 539B/8K Leak | 180ms TTFB | Max Post-TTFB Gap | Turn Alt |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Target SNI (www.apple.com via uTLS Chrome) | PASS | 18 / 28 | 0.000 / 0.000 | 0.0 / 0.0 B | 0.0 B | **0.00%** | **0.00%** | **11.34 ms** | **9.21 ms** | 0.42 |
| Unshaped REALITY (Direct Copy) | PASS | 30 / 60 | 0.433 / 0.305 | 64.3 / 3080.6 B | 122.0 B | **91.11%** | **37.78%** | **181.13 ms** | **0.00 ms** | 0.61 |
| REALITY + SNI-Morph (sni-adaptive) | PASS | 73 / 69 | 0.064 / 0.249 | 11.2 / 2233.9 B | 27.5 B | **0.00%** | **0.00%** | **9.29 ms** | **50.76 ms** | 0.54 |

## First 8 Outer AppData Record Wire Lengths (bytes)

- **Live `www.apple.com` C2S**: `[92 393 31 134 35 39 92 393]`
- **Unshaped REALITY C2S**: `[58 74 90 58 74 90 58 74]`
- **SNI-Morph C2S**: `[92 396 35 31 135 31 35 393]`

- **Live `www.apple.com` S2C**: `[5033 16406 7010 31 16406 6305 31 1474]`
- **Unshaped REALITY S2C**: `[58 74 90 58 74 90 58 74]`
- **SNI-Morph S2C**: `[249 5025 16406 7017 16406 95 111 79]`
