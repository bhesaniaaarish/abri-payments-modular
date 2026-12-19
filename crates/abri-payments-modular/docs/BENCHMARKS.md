# Benchmarks

**abri-payments-modular 0.1.0** · Author: Aarish Bhesania

## Method

`cargo bench --offline --bench throughput` builds a sandbox network per profile and times each step 200 times after 10 warm-up runs; the table shows the median in microseconds. Every message carries one issuer token and a 512-byte payload. Measured on 16 December 2026 on one core of a shared two-core cloud machine (Intel Xeon), AWS-LC 4.3.0 in FIPS mode, release build. Expect lower times on dedicated hardware; run the benchmark on yours.

## Results

| Profile | KEM keygen | Sig keygen | SDK seal | Switch route | Switch translate | Party B open | Envelope bytes | Without token |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `HYBRID`: ML-KEM-768 + X25519, ML-DSA-65 + ECDSA P-384 | 56 | 669 | 1587 | 1070 | 2085 | 1199 | 22335 | 12279 |
| `HYBRID_ED25519`: ML-KEM-768 + X25519, ML-DSA-65 + Ed25519 | 56 | 527 | 1483 | 754 | 1605 | 782 | 22239 | 12183 |
| `NIST_HYBRID`: ML-KEM-1024 + P-384, ML-DSA-87 + ECDSA P-384 | 159 | 829 | 2146 | 1636 | 2789 | 1499 | 26834 | 16778 |
| `NIST_HYBRID_P256`: ML-KEM-768 + P-256, ML-DSA-65 + ECDSA P-256 | 66 | 516 | 1478 | 858 | 1692 | 878 | 22272 | 12216 |
| `NIST_HYBRID_P521`: ML-KEM-1024 + P-521, ML-DSA-87 + ECDSA P-521 | 210 | 958 | 2459 | 2089 | 3455 | 1866 | 26978 | 16922 |
| `PURE_PQ`: ML-KEM-1024, ML-DSA-87 | 72 | 653 | 1655 | 825 | 1715 | 841 | 26445 | 16389 |
| `PURE_PQ_768`: ML-KEM-768, ML-DSA-65 | 49 | 508 | 1404 | 615 | 1405 | 645 | 22011 | 11955 |
| `PURE_PQ_512`: ML-KEM-512, ML-DSA-44 | 32 | 309 | 977 | 407 | 1028 | 534 | 19024 | 8968 |

The issuer's token key is ML-DSA-65 and its certified key ML-DSA-87 in every row, so the token cost and size are the same across profiles.

## Reading the numbers

- **Seal** verifies one token chain (three signatures), then makes three signatures (author, sender, hop) and one encapsulation.
- **Route** verifies two signatures, decapsulates, encapsulates and signs once. It is the cheapest step for the switch.
- **Translate** adds decryption, the author and token checks, and a fresh seal: about twice the cost of route.
- **Open** verifies the sender, hop, author and token chain and decapsulates once.
- At these medians one core handles about 300 to 2,500 messages a second per step, depending on the profile and step. Every step is independent per message, so throughput scales with cores.
- Size is dominated by signatures: ML-DSA-44, 65 and 87 signatures are 2,420, 3,309 and 4,627 bytes. The token's delegation carries the token key and the issuer's signature, which is why a token adds about 10 kilobytes. Fewer, broader tokens keep messages small.

## The hop axis

Measured on 19 December 2026 on the same class of machine, AWS-LC 4.3.0 in FIPS mode, release build. See [HOP-AXIS.md](HOP-AXIS.md).

**Size.** `cargo bench --offline --bench throughput` prints a second table with the hop at ML-DSA-44 (`Network::with_hop`). Sizes are exact; one issuer token and a 512-byte payload, as above.

| Profile | Envelope bytes | With hop axis | Saved | Without token | With hop axis |
|---|---:|---:|---:|---:|---:|
| `HYBRID` | 22339 | 21354 | 985 | 12283 | 11298 |
| `HYBRID_ED25519` | 22243 | 21290 | 953 | 12187 | 11234 |
| `NIST_HYBRID` | 26838 | 24535 | 2303 | 16782 | 14479 |
| `NIST_HYBRID_P256` | 22276 | 21323 | 953 | 12220 | 11267 |
| `NIST_HYBRID_P521` | 26982 | 24643 | 2339 | 16926 | 14587 |
| `PURE_PQ` | 26449 | 24242 | 2207 | 16393 | 14186 |
| `PURE_PQ_768` | 22015 | 21126 | 889 | 11959 | 11070 |
| `PURE_PQ_512` | 19028 | 19028 | 0 | 8972 | 8972 |

`PURE_PQ_512` already signs with ML-DSA-44, so the hop axis changes nothing there.

**Time.** A shared two-core machine is too noisy to compare two separate runs, so `cargo bench --offline --bench hop_axis` alternates the two networks run by run (1,100 measured runs each, no token, 512-byte payload) and reports medians in microseconds. Two repeat runs agreed within two percentage points.

| Profile | Switch route | With hop axis | Party B open | With hop axis |
|---|---:|---:|---:|---:|
| `HYBRID` | 1265 | 821 (-35%) | 1059 | 816 (-23%) |
| `NIST_HYBRID` | 1927 | 1296 (-33%) | 1422 | 1112 (-22%) |
| `PURE_PQ` | 965 | 634 (-34%) | 637 | 531 (-17%) |

Route saves the most because the switch both verifies the SDK's hop and signs its own under ML-DSA-44 instead of the profile suite; for the hybrid profiles that also drops the classical half of both operations. Open saves one verification out of the sender, hop, author and token checks.
