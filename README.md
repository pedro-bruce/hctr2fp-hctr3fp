# HCTR2-FP and HCTR3-FP in C

This project is a pure C implementation of format-preserving encryption algorithms HCTR2-FP and HCTR3-FP, based on paper [HCTR2-FP and HCTR3-FP: Format-Preserving Encryption from Wide-Block Ciphers](https://eprint.iacr.org/2025/1888.pdf). It also includes performance comparisons against FF1, the NIST format-preserving encryption standard, using an existing third-party implementation.

## Benchmarks

The following metrics are currently evaluated:

- Encryption time
- Decryption time
- Number of memory allocations
- Peak of memory allocations

To run the comparisons, you must clone the clang-fpe repository into `third_party/` and execute:
```
make compare
```

## Third-party code

The FF1 implementation used in the benchmarks is based on [mysto/clang-fpe](https://github.com/mysto/clang-fpe). This repository is an external dependency and is not authored or maintained by this project.
