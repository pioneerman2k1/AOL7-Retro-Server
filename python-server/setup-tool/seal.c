/* How a mail is locked:
 *
 * Each message has its own random key K. Subject and text are encrypted with it
 * (ChaCha20-Poly1305, numbers 1 and 2). K itself is locked once for every receiver, and for
 * the sender's own Sent Mail, with a key made from three shared secrets:
 *   1. ML-KEM-768 to the receiver    (holds against future quantum computers)
 *   2. X25519, one-time key to the receiver
 *   3. X25519, the sender's own key to the receiver: only the two of them can make it, so it
 *      proves who the sender is
 * They go through HKDF-SHA256 together with both people's keys and the whole head. The head
 * holds a hash of the sender's whole key and the locked text, so nothing can be moved to another
 * message, changed, or shown with a key that is not the sender's.
 *
 * A file is locked with a key made from K, which every receiver knows. So its tag is made once for each of them, with a
 * second key from the same secrets: nobody who got the message can exchange the file for the others.
 *
 * Head: version (1; 2, or 3 if a file belongs to the message), the sender's X25519 key, the locked subject, SHA-256 of the sender's ML-KEM and X25519 keys
 *       and the locked text.
 * Box:  ML-KEM ciphertext, one-time X25519 key, the locked K.
 */
#include <windows.h>
#include "picotls.h"
#include "picotls/minicrypto.h"
#include "chacha20poly1305.h"
#include "curve25519.h"
#include "sha2.h"
#include "seal.h"

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX aol7_mlkem768
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_CUSTOM_ZEROIZE
static inline void mlk_zeroize(void *p, size_t size) { ptls_clear_memory(p, size); }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#include "mlkem_native.c"
#include "mlkem_native.h"
#pragma clang diagnostic pop

#define VERSION 2
#define VERSION_FILE 3
#define KEM_PUBLIC 1184
#define KEM_BOX 1088
#define SUBJECT_AT 33
#define HASH_AT (SUBJECT_AT + SUBJECT_ROOM + TAG_SIZE)

BOOL key_from_seed(struct member_key *key) {
    cf_curve25519_mul_base(key->open + KEM_PUBLIC, key->seed + 64);
    return !aol7_mlkem768_keypair_derand(key->open, key->decapsulate, key->seed);
}

static const BYTE *numbered(BYTE to[12], BYTE number) {
    memset(to, 0, 12);
    to[11] = number;
    return to;
}

static void hash_text(const BYTE sender[PUBLIC_SIZE], const BYTE *locked, size_t size, BYTE to[32]) {
    cf_sha256_context hash;
    cf_sha256_init(&hash);
    cf_sha256_update(&hash, sender, PUBLIC_SIZE);
    cf_sha256_update(&hash, locked, size);
    cf_sha256_digest_final(&hash, to);
}

/* FALSE for the few keys that would make a secret everybody knows. */
static BOOL agree(BYTE to[32], const BYTE mine[32], const BYTE theirs[32]) {
    BYTE any = 0;
    int i;
    cf_curve25519_mul(to, mine, theirs);
    for (i = 0; i < 32; i++) any |= to[i];
    return any != 0;
}

/* The key that locks K, and the one for file_tag, from the three secrets and everything they must belong to. */
static BOOL lock_key(BYTE secrets[96], const BYTE *box, const BYTE *receiver, const BYTE *head, BYTE to[64]) {
    static const char NAME[] = "AOL7 server mail 1";
    BYTE info[32], early[32];
    cf_sha256_context hash;
    BOOL ok;
    cf_sha256_init(&hash);
    cf_sha256_update(&hash, NAME, sizeof NAME);
    cf_sha256_update(&hash, box, KEM_BOX + 32);
    cf_sha256_update(&hash, receiver, PUBLIC_SIZE);
    cf_sha256_update(&hash, head, HEAD_SIZE); /* includes the sender's key */
    cf_sha256_digest_final(&hash, info);
    ok = !ptls_hkdf_extract(&ptls_minicrypto_sha256, early, ptls_iovec_init(NAME, sizeof NAME), ptls_iovec_init(secrets, 96))
         && !ptls_hkdf_expand(&ptls_minicrypto_sha256, to, 64, ptls_iovec_init(early, 32), ptls_iovec_init(info, 32));
    ptls_clear_memory(secrets, 96);
    ptls_clear_memory(early, 32);
    return ok;
}

void seal_message(const struct member_key *sender, BOOL with_file, const char subject[SUBJECT_ROOM], const BYTE *text, size_t size,
                  BYTE message_key[32], BYTE head[HEAD_SIZE], BYTE *locked) {
    BYTE number[12];
    ptls_minicrypto_random_bytes(message_key, 32);
    head[0] = with_file ? VERSION_FILE : VERSION;
    memcpy(head + 1, sender->open + KEM_PUBLIC, 32);
    cf_chacha20poly1305_encrypt(message_key, numbered(number, 1), NULL, 0, (const BYTE *)subject, SUBJECT_ROOM, head + SUBJECT_AT,
                                head + SUBJECT_AT + SUBJECT_ROOM);
    cf_chacha20poly1305_encrypt(message_key, numbered(number, 2), NULL, 0, text, size, locked, locked + size);
    hash_text(sender->open, locked, size + TAG_SIZE, head + HASH_AT);
}

BOOL seal_box(const struct member_key *sender, const BYTE receiver[PUBLIC_SIZE], const BYTE head[HEAD_SIZE], const BYTE message_key[32],
              BYTE box[BOX_SIZE], BYTE file_key[32]) {
    BYTE secrets[96], once[32], random[32], key[64], number[12];
    BOOL ok;
    ptls_minicrypto_random_bytes(random, 32);
    ptls_minicrypto_random_bytes(once, 32);
    ok = !aol7_mlkem768_enc_derand(box, secrets, receiver, random); /* also checks the receiver's key */
    cf_curve25519_mul_base(box + KEM_BOX, once);
    ok = agree(secrets + 32, once, receiver + KEM_PUBLIC) && ok;
    ok = agree(secrets + 64, sender->seed + 64, receiver + KEM_PUBLIC) && ok;
    ok = ok && lock_key(secrets, box, receiver, head, key);
    if (ok) cf_chacha20poly1305_encrypt(key, numbered(number, 0), NULL, 0, message_key, 32, box + KEM_BOX + 32, box + KEM_BOX + 64);
    if (ok && file_key) memcpy(file_key, key + 32, 32);
    ptls_clear_memory(secrets, sizeof secrets);
    ptls_clear_memory(once, sizeof once);
    ptls_clear_memory(random, sizeof random);
    ptls_clear_memory(key, sizeof key);
    return ok;
}

BOOL open_box(const struct member_key *me, const BYTE head[HEAD_SIZE], const BYTE box[BOX_SIZE], BYTE message_key[32], char subject[SUBJECT_ROOM],
              BYTE file_key[32]) {
    BYTE secrets[96], key[64], number[12];
    BOOL ok;
    if ((head[0] != VERSION && head[0] != VERSION_FILE) || aol7_mlkem768_dec(secrets, box, me->decapsulate)) return FALSE;
    ok = agree(secrets + 32, me->seed + 64, box + KEM_BOX);
    ok = agree(secrets + 64, me->seed + 64, head + 1) && ok;
    ok = ok && lock_key(secrets, box, me->open, head, key)
         && !cf_chacha20poly1305_decrypt(key, numbered(number, 0), NULL, 0, box + KEM_BOX + 32, 32, box + KEM_BOX + 64, message_key)
         && !cf_chacha20poly1305_decrypt(message_key, numbered(number, 1), NULL, 0, head + SUBJECT_AT, SUBJECT_ROOM,
                                         head + SUBJECT_AT + SUBJECT_ROOM, (BYTE *)subject);
    if (ok && file_key) memcpy(file_key, key + 32, 32);
    ptls_clear_memory(secrets, sizeof secrets);
    ptls_clear_memory(key, sizeof key);
    return ok;
}

BOOL open_text(const BYTE sender[PUBLIC_SIZE], const BYTE head[HEAD_SIZE], const BYTE message_key[32], const BYTE *locked, size_t size, BYTE *text) {
    BYTE digest[32], number[12];
    if (size < TAG_SIZE || memcmp(sender + KEM_PUBLIC, head + 1, 32)) return FALSE;
    hash_text(sender, locked, size, digest);
    return !memcmp(digest, head + HASH_AT, 32)
        && !cf_chacha20poly1305_decrypt(message_key, numbered(number, 2), NULL, 0, locked, size - TAG_SIZE, locked + size - TAG_SIZE, text);
}

void file_name_lock(const BYTE message_key[32], const char name[FILE_NAME_ROOM], BYTE locked[FILE_NAME_ROOM + TAG_SIZE]) {
    BYTE number[12];
    cf_chacha20poly1305_encrypt(message_key, numbered(number, 3), NULL, 0, (const BYTE *)name, FILE_NAME_ROOM, locked, locked + FILE_NAME_ROOM);
}

BOOL file_name_open(const BYTE message_key[32], const BYTE locked[FILE_NAME_ROOM + TAG_SIZE], char name[FILE_NAME_ROOM]) {
    BYTE number[12];
    return !cf_chacha20poly1305_decrypt(message_key, numbered(number, 3), NULL, 0, locked, FILE_NAME_ROOM, locked + FILE_NAME_ROOM, (BYTE *)name);
}

void file_start(struct file_lock *f, const BYTE message_key[32]) {
    static const char NAME[] = "AOL7 server file 1";
    static const BYTE NONCE[8]; /* always the same, as every file has its own key */
    BYTE keys[64];
    ptls_hkdf_expand(&ptls_minicrypto_sha256, keys, sizeof keys, ptls_iovec_init(message_key, 32), ptls_iovec_init(NAME, sizeof NAME));
    cf_chacha20_init(&f->stream, keys, 32, NONCE);
    cf_hmac_init(&f->check, &cf_sha256, keys + 32, 32);
    ptls_clear_memory(keys, sizeof keys);
}

void file_lock(struct file_lock *f, BYTE *data, size_t size) {
    cf_chacha20_cipher(&f->stream, data, data, size);
    cf_hmac_update(&f->check, data, size);
}

void file_open(struct file_lock *f, BYTE *data, size_t size) {
    cf_hmac_update(&f->check, data, size);
    cf_chacha20_cipher(&f->stream, data, data, size);
}

void file_end(struct file_lock *f, BYTE tag[FILE_TAG_SIZE]) {
    cf_hmac_finish(&f->check, tag);
    ptls_clear_memory(f, sizeof *f);
}

void file_tag(const BYTE file_key[32], const BYTE name[FILE_NAME_ROOM + TAG_SIZE], BYTE tag[FILE_TAG_SIZE]) {
    cf_hmac_ctx check;
    cf_hmac_init(&check, &cf_sha256, file_key, 32);
    cf_hmac_update(&check, tag, FILE_TAG_SIZE);
    cf_hmac_update(&check, name, FILE_NAME_ROOM + TAG_SIZE);
    cf_hmac_finish(&check, tag);
}
