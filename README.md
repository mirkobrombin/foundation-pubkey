# pubkey

Keys with a public half for Foundation programs on Linux: RSA, the curves P-256, P-384, P-521 and secp256k1,
and Ed25519. The work is done by OpenSSL's libcrypto, 3.2 or newer.

- `ParsePrivate` and `ParsePublic` read keys in PEM, `ReadPrivate` and `ReadPublic` in DER: PKCS #8,
  `SubjectPublicKeyInfo` and the older forms of RSA and curves. `ParseLocked` reads a key that needs a
  password.
- `NewKey` makes a key of any `Kind`, and `NewRSAKey` one of RSA with another size than 3072 bits.
- `Sign` and `Verify` take a `Scheme`: RSA with the old padding or with PSS, ECDSA or Ed25519, each with
  SHA-256, SHA-384 or SHA-512 where that matters. `VerifyOld` checks SHA-1 in old files.
- `Encrypt` and `Decrypt` use RSA with OAEP. `Agree` is ECDH.
- `PEM`, `DER` and `LockedPEM` write keys.
- `Numbers`, `Point` and `Secret` take keys apart, as JSON Web Keys and devices need it, and `FromNumbers`,
  `FromPoint` and `FromSecret` put them together. `ToFixed` and `FromFixed` do the same for signatures of
  curves.

A key is checked when it is read: its size, its place on the curve and whether both halves belong together.
Keys of RSA below 1024 bits are refused, and new ones have at least 2048.

To encrypt more than a few bytes, encrypt them with a random key from
[crypto](https://github.com/mirkobrombin/foundation-crypto), and only that key with RSA.

## Use

```
dependency pubkey ^0.1.0 registry foundation
dependency octets ^0.1.0 registry foundation
```

```foundation
import octets
import pubkey

fn sign(source String, message String) Result<octets.Octets, String> {
    const key = pubkey.ParsePrivate(source) else reason {
        return .Err(reason)
    }
    key.Sign(.PSS256, octets.FromText(message))
}

fn isSigned(source String, message String, by octets.Octets) bool {
    const key = pubkey.ParsePublic(source) else {
        return false
    }
    key.Verify(.PSS256, octets.FromText(message), by)
}
```

The tests hold more than a thousand vectors of
[Wycheproof](https://github.com/C2SP/wycheproof), and keys and signatures of the `openssl` program, made for
them only. `gen/main.py` packs them.

The build needs the development files of OpenSSL.

## License

MIT OR Apache-2.0.
