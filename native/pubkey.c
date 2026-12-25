/* The operations of the pubkey package, done with OpenSSL's libcrypto.
 *
 * Every operation reads its inputs laid one after another in one buffer and
 * writes into a buffer of the given size. It returns how many bytes it wrote,
 * or a negative number: -1 for an input of the wrong shape, -2 when a check
 * fails, and -3 when the library fails. */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include "foundation/library.h"

#define PUBKEY_INVALID (-1)
#define PUBKEY_REFUSED (-2)
#define PUBKEY_FAILED (-3)

enum {
    PUBKEY_GENERATE = 1,
    PUBKEY_PUBLIC = 2,
    PUBKEY_SIGN = 3,
    PUBKEY_VERIFY = 4,
    PUBKEY_ENCRYPT = 5,
    PUBKEY_DECRYPT = 6,
    PUBKEY_READ_PRIVATE = 7,
    PUBKEY_READ_PUBLIC = 8,
    PUBKEY_LOCK = 9,
    PUBKEY_UNLOCK = 10,
    PUBKEY_DESCRIBE = 11,
    PUBKEY_AGREE = 12
};

enum {
    PUBKEY_RSA = 1,
    PUBKEY_P256 = 2,
    PUBKEY_P384 = 3,
    PUBKEY_P521 = 4,
    PUBKEY_K256 = 5,
    PUBKEY_ED25519 = 6
};

/* The rounds of PBKDF2 for new files with a password. */
#define PUBKEY_ROUNDS 600000

typedef struct {
    const uint8_t *key;
    size_t key_size;
    const uint8_t *data;
    size_t data_size;
    const uint8_t *rest;
    size_t rest_size;
} pubkey_input;

uint8_t *pubkey_buffer(uint64_t size) {
    uint8_t *buffer = fdn_alloc(size > 0 ? (size_t)size : 1);
    memset(buffer, 0, size > 0 ? (size_t)size : 1);
    return buffer;
}

void pubkey_release(uint8_t *buffer, uint64_t size) {
    OPENSSL_cleanse(buffer, size > 0 ? (size_t)size : 1);
    fdn_dealloc(buffer);
}

static const char *pubkey_group(uint32_t kind) {
    switch (kind) {
    case PUBKEY_P256:
        return "P-256";
    case PUBKEY_P384:
        return "P-384";
    case PUBKEY_P521:
        return "P-521";
    case PUBKEY_K256:
        return "secp256k1";
    default:
        return NULL;
    }
}

/* Returns the kind of a key, or 0 for one that the package does not know. A
 * curve has to be named: RFC 5480 forbids to write its numbers instead. */
static uint32_t pubkey_kind(EVP_PKEY *key) {
    char name[64];
    size_t size = 0;
    int spelled = 0;
    if (EVP_PKEY_is_a(key, "RSA")) {
        int bits = EVP_PKEY_get_bits(key);
        return bits >= 1024 && bits <= 16384 ? PUBKEY_RSA : 0;
    }
    if (EVP_PKEY_is_a(key, "ED25519"))
        return PUBKEY_ED25519;
    if (EVP_PKEY_get_int_param(key, OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS, &spelled) ==
            1 &&
        spelled != 0)
        return 0;
    if (!EVP_PKEY_is_a(key, "EC") ||
        EVP_PKEY_get_group_name(key, name, sizeof(name), &size) != 1)
        return 0;
    switch (OBJ_txt2nid(name)) {
    case NID_X9_62_prime256v1:
        return PUBKEY_P256;
    case NID_secp384r1:
        return PUBKEY_P384;
    case NID_secp521r1:
        return PUBKEY_P521;
    case NID_secp256k1:
        return PUBKEY_K256;
    default:
        return 0;
    }
}

static int64_t pubkey_copy(uint8_t *made, int size, uint8_t *out, uint64_t room) {
    int64_t result = PUBKEY_FAILED;
    if (made != NULL && size > 0 && (uint64_t)size <= room) {
        memcpy(out, made, (size_t)size);
        result = size;
    }
    if (made != NULL && size > 0)
        OPENSSL_cleanse(made, (size_t)size);
    OPENSSL_free(made);
    return result;
}

static int64_t pubkey_write_private(EVP_PKEY *key, uint8_t *out, uint64_t room) {
    uint8_t *made = NULL;
    PKCS8_PRIV_KEY_INFO *info = EVP_PKEY2PKCS8(key);
    int size = info != NULL ? i2d_PKCS8_PRIV_KEY_INFO(info, &made) : 0;
    PKCS8_PRIV_KEY_INFO_free(info);
    return pubkey_copy(made, size, out, room);
}

static int64_t pubkey_write_public(EVP_PKEY *key, uint8_t *out, uint64_t room) {
    uint8_t *made = NULL;
    int size = i2d_PUBKEY(key, &made);
    return pubkey_copy(made, size, out, room);
}

/* Reads a private key as this package keeps it, or a public one. */
static EVP_PKEY *pubkey_private(const uint8_t *data, size_t size) {
    const uint8_t *at = data;
    return d2i_AutoPrivateKey(NULL, &at, (long)size);
}

static EVP_PKEY *pubkey_public(const uint8_t *data, size_t size) {
    const uint8_t *at = data;
    return d2i_PUBKEY(NULL, &at, (long)size);
}

static int64_t pubkey_generate(uint32_t kind, uint32_t bits, uint8_t *out, uint64_t room) {
    EVP_PKEY *key = NULL;
    int64_t result;
    if (kind == PUBKEY_RSA)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits);
    else if (kind == PUBKEY_ED25519)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    else if (pubkey_group(kind) != NULL)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", pubkey_group(kind));
    if (key == NULL)
        return PUBKEY_FAILED;
    result = pubkey_write_private(key, out, room);
    EVP_PKEY_free(key);
    return result;
}

/* Checks that the parts of a private key belong together. */
static int pubkey_holds(EVP_PKEY *key, int whole) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new(key, NULL);
    int right = 0;
    if (context != NULL) {
        right = EVP_PKEY_public_check_quick(context) == 1;
        if (right && whole)
            right = EVP_PKEY_pairwise_check(context) == 1;
    }
    EVP_PKEY_CTX_free(context);
    return right;
}

static int64_t pubkey_read_private(const uint8_t *data, size_t size, uint8_t *out,
                                   uint64_t room) {
    const uint8_t *at = data;
    EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &at, (long)size);
    int64_t result = PUBKEY_INVALID;
    if (key != NULL && at == data + size && pubkey_kind(key) != 0) {
        result = pubkey_holds(key, 1) ? pubkey_write_private(key, out, room) : PUBKEY_REFUSED;
    }
    EVP_PKEY_free(key);
    return result;
}

static int64_t pubkey_read_public(const uint8_t *data, size_t size, uint8_t *out, uint64_t room) {
    const uint8_t *at = data;
    EVP_PKEY *key = d2i_PUBKEY(NULL, &at, (long)size);
    int64_t result = PUBKEY_INVALID;
    if (key == NULL) {
        at = data;
        key = d2i_PublicKey(EVP_PKEY_RSA, NULL, &at, (long)size);
    }
    if (key != NULL && at == data + size && pubkey_kind(key) != 0) {
        result = pubkey_holds(key, 0) ? pubkey_write_public(key, out, room) : PUBKEY_REFUSED;
    }
    EVP_PKEY_free(key);
    return result;
}

static const EVP_MD *pubkey_hash(uint32_t size) {
    switch (size) {
    case 20:
        return EVP_sha1();
    case 32:
        return EVP_sha256();
    case 48:
        return EVP_sha384();
    case 64:
        return EVP_sha512();
    default:
        return NULL;
    }
}

/* A scheme is the size of its hash, plus 256 for PSS padding. Zero stands for
 * the keys that need no hash. */
static int pubkey_scheme(EVP_PKEY *key, EVP_PKEY_CTX *context, uint32_t scheme) {
    if (pubkey_kind(key) != PUBKEY_RSA)
        return scheme < 256;
    if (scheme < 256)
        return scheme != 0 && EVP_PKEY_CTX_set_rsa_padding(context, RSA_PKCS1_PADDING) == 1;
    return EVP_PKEY_CTX_set_rsa_padding(context, RSA_PKCS1_PSS_PADDING) == 1 &&
           EVP_PKEY_CTX_set_rsa_pss_saltlen(context, RSA_PSS_SALTLEN_DIGEST) == 1;
}

static int pubkey_fits(EVP_PKEY *key, uint32_t scheme) {
    uint32_t kind = pubkey_kind(key);
    if (kind == 0)
        return 0;
    if (kind == PUBKEY_ED25519)
        return scheme == 0;
    return pubkey_hash(scheme & 255) != NULL;
}

static int64_t pubkey_sign(const pubkey_input *in, uint32_t scheme, uint8_t *out, uint64_t room) {
    EVP_PKEY *key = pubkey_private(in->key, in->key_size);
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    EVP_PKEY_CTX *context = NULL;
    size_t size = (size_t)room;
    int64_t result = PUBKEY_INVALID;
    if (key != NULL && hash != NULL && pubkey_fits(key, scheme) && (scheme & 255) != 20) {
        result = PUBKEY_FAILED;
        if (EVP_DigestSignInit(hash, &context, pubkey_hash(scheme & 255), NULL, key) == 1 &&
            pubkey_scheme(key, context, scheme) &&
            EVP_DigestSign(hash, out, &size, in->data, in->data_size) == 1)
            result = (int64_t)size;
    }
    EVP_MD_CTX_free(hash);
    EVP_PKEY_free(key);
    return result;
}

static int64_t pubkey_verify(const pubkey_input *in, uint32_t scheme) {
    EVP_PKEY *key = pubkey_public(in->key, in->key_size);
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    EVP_PKEY_CTX *context = NULL;
    int64_t result = PUBKEY_INVALID;
    if (key != NULL && hash != NULL && pubkey_fits(key, scheme)) {
        result = PUBKEY_REFUSED;
        if (EVP_DigestVerifyInit(hash, &context, pubkey_hash(scheme & 255), NULL, key) == 1 &&
            pubkey_scheme(key, context, scheme) &&
            EVP_DigestVerify(hash, in->rest, in->rest_size, in->data, in->data_size) == 1)
            result = 0;
    }
    EVP_MD_CTX_free(hash);
    EVP_PKEY_free(key);
    return result;
}

static int pubkey_oaep(EVP_PKEY_CTX *context, const pubkey_input *in, uint32_t hash) {
    uint8_t *label = NULL;
    if (EVP_PKEY_CTX_set_rsa_padding(context, RSA_PKCS1_OAEP_PADDING) != 1 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(context, pubkey_hash(hash)) != 1 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(context, pubkey_hash(hash)) != 1)
        return 0;
    if (in->rest_size == 0)
        return 1;
    label = OPENSSL_memdup(in->rest, in->rest_size);
    if (label == NULL)
        return 0;
    if (EVP_PKEY_CTX_set0_rsa_oaep_label(context, label, (int)in->rest_size) == 1)
        return 1;
    OPENSSL_free(label);
    return 0;
}

static int64_t pubkey_crypt(const pubkey_input *in, int decrypts, uint32_t hash, uint8_t *out,
                            uint64_t room) {
    EVP_PKEY *key = decrypts ? pubkey_private(in->key, in->key_size)
                             : pubkey_public(in->key, in->key_size);
    EVP_PKEY_CTX *context = NULL;
    size_t size = (size_t)room;
    int64_t result = PUBKEY_INVALID;
    int right = 0;
    if (key == NULL || pubkey_kind(key) != PUBKEY_RSA || pubkey_hash(hash) == NULL) {
        EVP_PKEY_free(key);
        return result;
    }
    context = EVP_PKEY_CTX_new(key, NULL);
    result = PUBKEY_FAILED;
    if (context != NULL &&
        (decrypts ? EVP_PKEY_decrypt_init(context) : EVP_PKEY_encrypt_init(context)) == 1 &&
        pubkey_oaep(context, in, hash)) {
        right = decrypts ? EVP_PKEY_decrypt(context, out, &size, in->data, in->data_size)
                         : EVP_PKEY_encrypt(context, out, &size, in->data, in->data_size);
        result = right == 1 ? (int64_t)size : PUBKEY_REFUSED;
    }
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(key);
    return result;
}

/* Encrypts a private key with a password: PBES2 with PBKDF2 over HMAC-SHA-256
 * and AES-256-CBC, which every program reads. */
static int64_t pubkey_lock(const pubkey_input *in, uint8_t *out, uint64_t room) {
    EVP_PKEY *key = pubkey_private(in->key, in->key_size);
    PKCS8_PRIV_KEY_INFO *info = key != NULL ? EVP_PKEY2PKCS8(key) : NULL;
    X509_ALGOR *kind = NULL;
    X509_SIG *sealed = NULL;
    uint8_t *made = NULL;
    int size = 0;
    if (info != NULL)
        kind = PKCS5_pbe2_set_iv(EVP_aes_256_cbc(), PUBKEY_ROUNDS, NULL, 16, NULL,
                                 NID_hmacWithSHA256);
    if (kind != NULL)
        sealed = PKCS8_set0_pbe((const char *)in->data, (int)in->data_size, info, kind);
    if (sealed != NULL)
        size = i2d_X509_SIG(sealed, &made);
    else
        X509_ALGOR_free(kind);
    X509_SIG_free(sealed);
    PKCS8_PRIV_KEY_INFO_free(info);
    EVP_PKEY_free(key);
    return pubkey_copy(made, size, out, room);
}

static int64_t pubkey_unlock(const pubkey_input *in, uint8_t *out, uint64_t room) {
    const uint8_t *at = in->key;
    X509_SIG *sealed = d2i_X509_SIG(NULL, &at, (long)in->key_size);
    PKCS8_PRIV_KEY_INFO *info = NULL;
    EVP_PKEY *key = NULL;
    int64_t result = PUBKEY_INVALID;
    if (sealed != NULL && at == in->key + in->key_size) {
        result = PUBKEY_REFUSED;
        info = PKCS8_decrypt(sealed, (const char *)in->data, (int)in->data_size);
    }
    if (info != NULL)
        key = EVP_PKCS82PKEY(info);
    if (key != NULL && pubkey_kind(key) != 0 && pubkey_holds(key, 1))
        result = pubkey_write_private(key, out, room);
    EVP_PKEY_free(key);
    PKCS8_PRIV_KEY_INFO_free(info);
    X509_SIG_free(sealed);
    return result;
}

static int64_t pubkey_describe(const pubkey_input *in, uint8_t *out, uint64_t room) {
    EVP_PKEY *key = pubkey_public(in->key, in->key_size);
    int bits;
    if (key == NULL || room < 3) {
        EVP_PKEY_free(key);
        return PUBKEY_INVALID;
    }
    bits = EVP_PKEY_get_bits(key);
    out[0] = (uint8_t)pubkey_kind(key);
    out[1] = (uint8_t)(bits >> 8);
    out[2] = (uint8_t)bits;
    EVP_PKEY_free(key);
    return 3;
}

static int64_t pubkey_agree(const pubkey_input *in, uint8_t *out, uint64_t room) {
    EVP_PKEY *key = pubkey_private(in->key, in->key_size);
    EVP_PKEY *other = pubkey_public(in->data, in->data_size);
    EVP_PKEY_CTX *context = NULL;
    size_t size = (size_t)room;
    int64_t result = PUBKEY_INVALID;
    if (key != NULL && other != NULL && pubkey_group(pubkey_kind(key)) != NULL &&
        pubkey_kind(key) == pubkey_kind(other)) {
        context = EVP_PKEY_CTX_new(key, NULL);
        result = PUBKEY_FAILED;
        if (context != NULL && EVP_PKEY_derive_init(context) == 1 &&
            EVP_PKEY_derive_set_peer(context, other) == 1 &&
            EVP_PKEY_derive(context, out, &size) == 1)
            result = (int64_t)size;
    }
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(other);
    EVP_PKEY_free(key);
    return result;
}

static int64_t pubkey_perform(uint32_t operation, const pubkey_input *in, uint32_t choice,
                              uint8_t *out, uint64_t room) {
    EVP_PKEY *key;
    int64_t result;
    switch (operation) {
    case PUBKEY_GENERATE:
        return pubkey_generate(choice & 255, choice >> 8, out, room);
    case PUBKEY_PUBLIC:
        key = pubkey_private(in->key, in->key_size);
        result = key != NULL ? pubkey_write_public(key, out, room) : PUBKEY_INVALID;
        EVP_PKEY_free(key);
        return result;
    case PUBKEY_SIGN:
        return pubkey_sign(in, choice, out, room);
    case PUBKEY_VERIFY:
        return pubkey_verify(in, choice);
    case PUBKEY_ENCRYPT:
        return pubkey_crypt(in, 0, choice, out, room);
    case PUBKEY_DECRYPT:
        return pubkey_crypt(in, 1, choice, out, room);
    case PUBKEY_READ_PRIVATE:
        return pubkey_read_private(in->key, in->key_size, out, room);
    case PUBKEY_READ_PUBLIC:
        return pubkey_read_public(in->key, in->key_size, out, room);
    case PUBKEY_LOCK:
        return pubkey_lock(in, out, room);
    case PUBKEY_UNLOCK:
        return pubkey_unlock(in, out, room);
    case PUBKEY_DESCRIBE:
        return pubkey_describe(in, out, room);
    case PUBKEY_AGREE:
        return pubkey_agree(in, out, room);
    default:
        return PUBKEY_INVALID;
    }
}

/* `first` bytes of the input are the key, `second` more are the data, and the
 * rest is the signature or the label. */
int64_t pubkey_run(uint32_t operation, const uint8_t *input, uint64_t size, uint64_t first,
                   uint64_t second, uint32_t choice, uint8_t *out, uint64_t room) {
    pubkey_input in;
    int64_t result;
    if (size > INT32_MAX || first > size || second > size - first)
        return PUBKEY_INVALID;
    in.key = input;
    in.key_size = (size_t)first;
    in.data = input + first;
    in.data_size = (size_t)second;
    in.rest = input + first + second;
    in.rest_size = (size_t)(size - first - second);
    result = pubkey_perform(operation, &in, choice, out, room);
    ERR_clear_error();
    return result;
}
