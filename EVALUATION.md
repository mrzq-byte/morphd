# SNI-Morph Quantitative Side-Channel Evaluation

- **Target SNI / Dest**: `www.apple.com` (`www.apple.com:443`)
- **Negotiated ALPN / Tickets**: `h2` / `[271 271 62]`
- **Live SNI TTFB (ms)**: min=20.26, p50=20.61, p90=23.21
- **Target Bootstrap C2S**: `[92 393 31 134 48]`
- **Target Bootstrap S2C**: `[16406 16406 11066 31 16406]`

## Comparison Across Workloads (SSH-Interactive + TLS-in-TLS 180ms + Bulk-8K)

| Transport | Integrity | C2S/S2C Records | KS Dist (C2S / S2C) | W1 Dist (C2S / S2C) | First-Flight MAE | All-Sig Leak | 539B/8K Leak | Env Exceed | 180ms TTFB | Max Post-TTFB Gap | Turn Alt |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Target SNI (www.apple.com via uTLS Chrome) | PASS | 21 / 25 | 0.000 / 0.000 | 0.0 / 0.0 B | 0.0 B | **0.00%** | **0.00%** | **0.00%** | **20.61 ms** | **21.97 ms** | 0.42 |
| Unshaped REALITY (Direct Copy) | PASS | 30 / 61 | 0.438 / 0.464 | 55.8 / 3645.4 B | 122.0 B | **90.11%** | **37.36%** | **0.00%** | **181.31 ms** | **0.00 ms** | 0.60 |
| REALITY + SNI-Morph (sni-adaptive) | PASS | 76 / 86 | 0.094 / 0.198 | 20.8 / 1666.5 B | 2.5 B | **0.00%** | **0.00%** | **0.00%** | **20.84 ms** | **24.34 ms** | 0.53 |

## First 8 Outer AppData Record Wire Lengths (bytes)

- **Live `www.apple.com` C2S**: `[92 393 31 134 48 35 39 92]`
- **Unshaped REALITY C2S**: `[58 74 90 58 74 90 58 74]`
- **SNI-Morph C2S**: `[92 386 31 137 35 48 393 48]`

- **Live `www.apple.com` S2C**: `[16406 16406 11066 31 16406 6979 31 1417]`
- **Unshaped REALITY S2C**: `[58 74 90 58 74 90 58 74]`
- **SNI-Morph S2C**: `[16406 16406 11071 31 16406 1417 31 1417]`
