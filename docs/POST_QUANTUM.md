# Post-quantum considerations

What post-quantum support would need in KeyRack, kept from the May 2026
cryptographic analysis when the rest of that document left this repository.
KeyRack does not implement any post-quantum algorithm today.

## PQC-vulnerable algorithms in KeyRack

| Algorithm | PQC Vulnerability | Threat |
|---|---|---|
| AES-256-GCM | **Grover's algorithm** reduces effective security from 256-bit to 128-bit | 128-bit post-quantum security is sufficient; no migration needed |
| Ed25519 | **Shor's algorithm** breaks elliptic curve discrete log | Private key recovery from public key; signatures become forgeable |
| ECDSA P-256 | **Shor's algorithm** | Same as Ed25519 |
| RSA (all sizes) | **Shor's algorithm** breaks integer factoring | Private key recovery; all RSA key sizes are equally vulnerable |
| BLAKE3 | **Grover's algorithm** reduces collision resistance from 2^128 to 2^85 | Still computationally infeasible; no practical threat |
| SHA-256 | **Grover's algorithm** reduces collision resistance from 2^128 to 2^85 | Same as BLAKE3 |

**Summary:** AES-256 and hash functions are post-quantum safe at current key sizes. All asymmetric algorithms (Ed25519, ECDSA P-256, RSA) are vulnerable to Shor's algorithm on a cryptographically relevant quantum computer.

## NIST PQC migration timeline

Per NIST IR 8547 (2024):
- **By 2030**: Deprecation of algorithms with ~112-bit classical security (RSA-2048, P-256 in some interpretations)
- **By 2035**: Complete removal of all quantum-vulnerable algorithms from NIST standards

NIST has published:
- **FIPS 203**: ML-KEM (key encapsulation, replaces RSA/ECDH for key establishment)
- **FIPS 204**: ML-DSA (digital signatures, replaces RSA-PSS/ECDSA)
- **FIPS 205**: SLH-DSA (hash-based signatures, alternative to ML-DSA)
- **FIPS 206**: FN-DSA (lattice-based signatures with smaller signatures)

## Does KeyRack's architecture support PQC?

**Yes, with modifications.** The `CryptoProvider` trait is algorithm-agnostic:

```rust
pub trait CryptoProvider: Send + Sync {
    async fn generate_key(&self, spec: &KeySpec) -> Result<KeyHandle>;
    async fn sign(&self, handle: &KeyHandle, algorithm: SigningAlgorithm, message: &[u8]) -> Result<Vec<u8>>;
    // ...
}
```

Adding PQC requires:

1. **Extend `KeySpec`**: Add `MlKem768`, `MlDsa65`, `SlhDsa128s`, etc.
2. **Extend `SigningAlgorithm`**: Add `MlDsa65`, `SlhDsa128s`, etc.
3. **Add `EncapsulationAlgorithm`**: ML-KEM uses a KEM (Key Encapsulation Mechanism) paradigm, not direct encryption. The `CryptoProvider` trait would need an `encapsulate/decapsulate` method pair.
4. **Update ciphertext header**: The header version field (u16) allows versioning. A v2 header could accommodate PQC algorithm identifiers.
5. **Implement in providers**: The software provider needs `pqcrypto` or `ml-kem`/`ml-dsa` crates. PKCS#11 HSMs need firmware support (some HSMs already support ML-KEM/ML-DSA in 2026).

**Assessment:** The architecture is extensible for PQC. The main work is in the `KeySpec`/`SigningAlgorithm` enums and provider implementations. The LID derivation and ciphertext header format do not need changes (they use hash functions, which are PQC-safe).

**Recommendation:** Begin PQC integration in V2. Add ML-DSA as a signing algorithm and ML-KEM for key establishment. Support hybrid schemes (e.g., X25519+ML-KEM) for defense-in-depth during the transition period.
