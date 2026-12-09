# SNI-Morph Quantitative Side-Channel Evaluation

- **Target SNI / Dest**: `www.apple.com` (`www.apple.com:443`)
- **Negotiated ALPN / Tickets**: `h2` / `[279 279 62]`
- **Live SNI TTFB (ms)**: min=13.78, p50=13.87, p90=15.62
- **Target Bootstrap C2S**: `[92 393 31 134 48]`
- **Target Bootstrap S2C**: `[2099 16406 16406 58 8989]`

## Comparison Across Workloads (SSH-Interactive + TLS-in-TLS 180ms + Bulk-8K)

| Transport | Integrity | C2S/S2C Records | KS Dist (C2S / S2C) | W1 Dist (C2S / S2C) | First-Flight MAE | All-Sig Leak | 539B/8K Leak | 180ms TTFB | Max Post-TTFB Gap | Turn Alt |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Target SNI (www.apple.com via uTLS Chrome) | PASS | 18 / 29 | 0.000 / 0.000 | 0.0 / 0.0 B | 0.0 B | **2.13%** | **0.00%** | **13.87 ms** | **16.84 ms** | 0.41 |
| Unshaped REALITY (Direct Copy) | PASS | 30 / 61 | 0.433 / 0.397 | 62.1 / 3245.8 B | 122.0 B | **90.11%** | **37.36%** | **181.24 ms** | **0.00 ms** | 0.60 |
| REALITY + SNI-Morph (sni-adaptive) | PASS | 70 / 80 | 0.062 / 0.260 | 13.4 / 1165.8 B | 1.2 B | **2.67%** | **0.00%** | **14.06 ms** | **17.59 ms** | 0.54 |

## First 8 Outer AppData Record Wire Lengths (bytes)

- **Live `www.apple.com` C2S**: `[92 393 31 134 48 39 92 393]`
- **Unshaped REALITY C2S**: `[58 74 90 58 74 90 58 74]`
- **SNI-Morph C2S**: `[92 395 31 131 31 48 393 134]`

- **Live `www.apple.com` S2C**: `[2099 16406 16406 58 8989 31 16406 6320]`
- **Unshaped REALITY S2C**: `[58 74 90 58 74 90 58 74]`
- **SNI-Morph S2C**: `[460 2098 465 16406 16406 8987 95 111]`
