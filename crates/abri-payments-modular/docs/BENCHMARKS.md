# Benchmarks

**abri-payments-modular 0.1.0** · Author: Aarish Bhesania

## Method

`cargo bench --offline --bench throughput` builds a sandbox network per profile and times each step 200 times after 10 warm-up runs; the table shows the median in microseconds. Every message carries one issuer token and a 512-byte payload. Measured on 16 December 2026 on one core of a shared two-core cloud machine (Intel Xeon), AWS-LC 4.3.0 in FIPS mode, release build. Expect lower times on dedicated hardware; run the benchmark on yours.

## Results

| Profile | KEM keygen | Sig keygen | SDK seal | Switch route | Switch translate | Bank open | Envelope bytes | Without token |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 + X25519, ML-DSA-65 + ECDSA P-384 | 56 | 673 | 1588 | 1141 | 2151 | 1209 | 22335 | 12279 |
| ML-KEM-1024 + P-384, ML-DSA-87 + ECDSA P-384 | 160 | 830 | 2041 | 1594 | 2783 | 1493 | 26834 | 16778 |
| ML-KEM-1024, ML-DSA-87 | 72 | 650 | 1589 | 834 | 1733 | 839 | 26445 | 16389 |

## Reading the numbers

- **Seal** verifies one token chain (three signatures), then makes three signatures (author, sender, hop) and one encapsulation.
- **Route** verifies two signatures, decapsulates, encapsulates and signs once. It is the cheapest step for the switch.
- **Translate** adds decryption, the author and token checks, and a fresh seal: about twice the cost of route.
- **Open** verifies the sender, hop, author and token chain and decapsulates once.
- At these medians one core handles about 500 to 1,200 messages a second per step. Every step is independent per message, so throughput scales with cores.
- Size is dominated by signatures: ML-DSA-65 signatures are 3,309 bytes and ML-DSA-87 signatures 4,627 bytes. The token's delegation carries the token key and the issuer's signature, which is why a token adds about 10 kilobytes. Fewer, broader tokens keep messages small.
