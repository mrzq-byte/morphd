# SNI-Morph Quantitative Side-Channel Evaluation

- **Target SNI / Dest**: `www.apple.com` (`www.apple.com:443`)
- **Negotiated ALPN / Tickets**: `h2` / `[279 279 62]`
- **Live SNI TTFB (ms)**: min=13.74, p50=17.74, p90=45.45
- **Target Bootstrap C2S**: `[92 393 31 134 48]`
- **Target Bootstrap S2C**: `[16406 15609 11891 31 16406]`

## Comparison Across Workloads (SSH-Interactive + TLS-in-TLS 180ms + Bulk-8K)

| Transport | Integrity | C2S/S2C Records | KS Dist (C2S / S2C) | W1 Dist (C2S / S2C) | First-Flight MAE | All-Sig Leak | 539B/8K Leak | Env Exceed | 180ms TTFB | Max Post-TTFB Gap | Turn Alt |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Target SNI (www.apple.com via uTLS Chrome) | PASS | 18 / 30 | 0.000 / 0.000 | 0.0 / 0.0 B | 0.0 B | **2.08%** | **0.00%** | **0.00%** | **17.74 ms** | **11.70 ms** | 0.40 |
| Unshaped REALITY (Direct Copy) | PASS | 30 / 61 | 0.433 / 0.384 | 62.1 / 3236.7 B | 122.0 B | **90.11%** | **37.36%** | **0.00%** | **181.21 ms** | **0.00 ms** | 0.60 |
| REALITY + SNI-Morph (sni-adaptive) | PASS | 61 / 88 | 0.109 / 0.140 | 23.4 / 948.2 B | 3.8 B | **2.68%** | **0.00%** | **0.00%** | **15.76 ms** | **24.36 ms** | 0.51 |

## First 8 Outer AppData Record Wire Lengths (bytes)

- **Live `www.apple.com` C2S**: `[92 393 31 134 48 39 92 393]`
- **Unshaped REALITY C2S**: `[58 74 90 58 74 90 58 74]`
- **SNI-Morph C2S**: `[92 385 31 141 48 393 31 393]`

- **Live `www.apple.com` S2C**: `[16406 15609 11891 31 16406 6320 31 1472]`
- **Unshaped REALITY S2C**: `[58 74 90 58 74 90 58 74]`
- **SNI-Morph S2C**: `[16406 15607 11890 31 31 234 16406 31]`
