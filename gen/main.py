"""Packs vectors of Wycheproof, and makes keys and signatures with OpenSSL.

Run it with a directory that holds the files of `testvectors_v1` in
https://github.com/C2SP/wycheproof. A line of `vectors.txt` is a kind, the
scheme, the number of a key, a text, a signature or a label, the plain bytes, and
whether it is right. The scheme `short` is PSS without a salt. Only the vectors that must be right or wrong are taken,
and of a file with many, those that differ by their flags.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "testdata")
SIGNED = {"ecdsa_secp256r1_sha256": "ECDSA256", "ecdsa_secp256k1_sha256": "ECDSA256", "ecdsa_secp384r1_sha384": "ECDSA384",
          "ecdsa_secp521r1_sha512": "ECDSA512", "ed25519": "EdDSA", "rsa_signature_2048_sha256": "RSA256",
          "rsa_pss_2048_sha256_mgf1_32": "PSS256", "rsa_pss_3072_sha256_mgf1_32": "PSS256", "rsa_pss_2048_sha384_mgf1_48": "PSS384",
          "rsa_pss_4096_sha512_mgf1_64": "PSS512", "rsa_pss_2048_sha256_mgf1_0": "short"}
SEALED = {"rsa_oaep_2048_sha1_mgf1sha1": "SHA1", "rsa_oaep_2048_sha256_mgf1sha256": "SHA256",
          "rsa_oaep_2048_sha384_mgf1sha384": "SHA384", "rsa_oaep_2048_sha512_mgf1sha512": "SHA512"}


def groups(name):
    with open(os.path.join(sys.argv[1], name + "_test.json"), encoding="utf-8") as file:
        return json.load(file)["testGroups"]


def chosen(tests, seen):
    for test in tests:
        kind = (test["result"], *test["flags"])
        seen[kind] = seen.get(kind, 0) + 1
        if test["result"] != "acceptable" and seen[kind] <= 12:
            yield test


lines, keys = [], []


def number(key):
    if key not in keys:
        keys.append(key)
    return keys.index(key)


for name, scheme in SIGNED.items():
    seen = {}
    for group in groups(name):
        for test in chosen(group["tests"], seen):
            # What is wrong for no salt can be right for the usual one.
            if scheme == "short" and test["result"] != "valid":
                continue
            lines.append(["sign", scheme, number(group["publicKeyDer"]), test["msg"], test["sig"], "", test["result"]])
for name, scheme in SEALED.items():
    seen = {}
    for group in groups(name):
        for test in chosen(group["tests"], seen):
            lines.append(["open", scheme, number(group["privateKeyPkcs8"]), test["ct"], test["label"], test["msg"], test["result"]])
with open(os.path.join(DATA, "vectors.txt"), "w", encoding="utf-8") as out:
    for key in keys:
        out.write(f"key {key}\n")
    for line in lines:
        out.write(" ".join(str(part) or "-" for part in line) + "\n")


def run(*command):
    subprocess.run(["openssl", *command], check=True, cwd=DATA)


with open(os.path.join(DATA, "message.txt"), "w", encoding="utf-8") as out:
    out.write("a message\n")
run("genrsa", "-traditional", "-out", "rsa.pem", "2048")
run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "p256.pem")
run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521", "-out", "p521.pem")
run("genpkey", "-algorithm", "ed25519", "-out", "ed25519.pem")
run("pkcs8", "-topk8", "-in", "p256.pem", "-passout", "pass:parola", "-scrypt", "-out", "locked.pem")
for name in ("rsa", "p256", "p521", "ed25519"):
    run("pkey", "-in", name + ".pem", "-pubout", "-out", name + ".pub.pem")
run("dgst", "-sha256", "-sign", "rsa.pem", "-out", "rsa.sig", "message.txt")
run("dgst", "-sha256", "-sign", "p256.pem", "-out", "p256.sig", "message.txt")
run("dgst", "-sha1", "-sign", "rsa.pem", "-out", "old.sig", "message.txt")
