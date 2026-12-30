/* TLS 1.3 to a server whose certificate we have a copy of. Key exchange is X25519 together
   with ML-KEM-768 (safe against future quantum computers) or X25519 alone with older servers;
   the traffic is encrypted with ChaCha20-Poly1305. */
#include <windows.h>
#include <wincrypt.h>
#include "picotls.h"
#include "picotls/minicrypto.h"
#include "drbg.h"
#include "sha2.h"
#include "uECC.h"
#include "secure.h"

/* ---- random numbers ---- */

static cf_hash_drbg_sha256 generator;
static BOOL seeded;

static unsigned __int64 cycles(void) { unsigned int a, d; __asm__ volatile("rdtsc" : "=a"(a), "=d"(d)); return (unsigned __int64)d << 32 | a; }

/* Windows 98's own generator is old, so its output is mixed with everything else that differs
   from one moment and one computer to the next. More of it is added all the time. */
void secure_stir(const void *more, size_t size) {
    struct { BYTE windows[64]; LARGE_INTEGER counter; unsigned __int64 cycles; FILETIME time; POINT mouse; MEMORYSTATUS memory;
             DWORD ticks, process, thread, message; BYTE jitter[64]; } seed;
    BYTE digest[32];
    cf_sha256_context hash;
    HCRYPTPROV provider = 0;
    BOOL good = seeded;
    int i;
    memset(&seed, 0, sizeof seed);
    cf_sha256_init(&hash);
    if (!seeded) {
        if (CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            good = CryptGenRandom(provider, sizeof seed.windows, seed.windows);
            CryptReleaseContext(provider, 0);
        }
        for (i = 0; i < 64; i++) { /* how long short waits take */
            if (i % 8 == 0) Sleep(1);
            seed.jitter[i] = (BYTE)cycles();
        }
        for (i = 0; !good && i < 512; i++) { /* Windows gave nothing, so this has to be enough: a few seconds */
            Sleep(1);
            seed.cycles = cycles();
            QueryPerformanceCounter(&seed.counter);
            cf_sha256_update(&hash, &seed, sizeof seed);
        }
    }
    QueryPerformanceCounter(&seed.counter);
    seed.cycles = cycles();
    GetSystemTimeAsFileTime(&seed.time);
    GetCursorPos(&seed.mouse);
    seed.memory.dwLength = sizeof seed.memory;
    GlobalMemoryStatus(&seed.memory);
    seed.ticks = GetTickCount();
    seed.process = GetCurrentProcessId();
    seed.thread = GetCurrentThreadId();
    seed.message = GetMessagePos();
    cf_sha256_update(&hash, &seed, sizeof seed);
    if (size) cf_sha256_update(&hash, more, size);
    cf_sha256_digest_final(&hash, digest);
    if (seeded) cf_hash_drbg_sha256_reseed(&generator, digest, sizeof digest, NULL, 0);
    else cf_hash_drbg_sha256_init(&generator, digest, sizeof digest, &seed.counter, sizeof seed.counter, "aol7", 4);
    seeded = TRUE;
    ptls_clear_memory(&seed, sizeof seed);
    ptls_clear_memory(digest, sizeof digest);
}

void ptls_minicrypto_random_bytes(void *to, size_t size) { /* the library asks here */
    if (!seeded || cf_hash_drbg_sha256_needs_reseed(&generator)) secure_stir(NULL, 0);
    cf_hash_drbg_sha256_gen(&generator, to, size);
}

/* ---- the server's certificate ---- */

/* An elliptic curve key on P-256 as it stands in a certificate; the 64 bytes of the key follow. */
static const BYTE P256_KEY[27] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
                                  0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};

/* Reads a .crt file (PEM) into its bytes. Returns their number, or 0. */
size_t secure_certificate(const char *text, BYTE *to, size_t room) {
    static const char BEGIN[] = "-----BEGIN CERTIFICATE-----";
    DWORD bits = 0;
    int count = 0, value;
    size_t size = 0;
    char c;
    for (; *text && strncmp(text, BEGIN, sizeof BEGIN - 1); text++) {}
    if (!*text) return 0;
    for (text += sizeof BEGIN - 1; (c = *text) && c != '-' && c != '='; text++) {
        if (c >= 'A' && c <= 'Z') value = c - 'A';
        else if (c >= 'a' && c <= 'z') value = c - 'a' + 26;
        else if (c >= '0' && c <= '9') value = c - '0' + 52;
        else if (c == '+') value = 62;
        else if (c == '/') value = 63;
        else if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        else return 0;
        bits = bits << 6 | value;
        if ((count += 6) >= 8) {
            if (size == room) return 0;
            to[size++] = (BYTE)(bits >> (count -= 8));
        }
    }
    return c ? size : 0;
}

/* One of the two numbers of a signature: at most 33 bytes, to 32. */
static const BYTE *number(const BYTE *p, const BYTE *end, BYTE to[32]) {
    size_t size;
    if (end - p < 2 || *p++ != 2 || (size = *p++) > 33 || !size || size > (size_t)(end - p)) return NULL;
    if (size == 33) {
        if (*p) return NULL;
        p++, size--;
    }
    memset(to, 0, 32);
    memcpy(to + 32 - size, p, size);
    return p + size;
}

static int check_signature(void *key, uint16_t algorithm, ptls_iovec_t data, ptls_iovec_t signature) {
    BYTE digest[32], numbers[64];
    const BYTE *p = signature.base, *end = p + signature.len;
    cf_sha256_context hash;
    if (!signature.len) return 0; /* only a request to clean up; the connection has failed already */
    if (algorithm != PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256 || signature.len < 8 || p[0] != 0x30 || p[1] != signature.len - 2)
        return PTLS_ALERT_DECRYPT_ERROR;
    if (!(p = number(p + 2, end, numbers)) || !(p = number(p, end, numbers + 32)) || p != end) return PTLS_ALERT_DECRYPT_ERROR;
    cf_sha256_init(&hash);
    cf_sha256_update(&hash, data.base, data.len);
    cf_sha256_digest_final(&hash, digest);
    return uECC_verify(key, digest, sizeof digest, numbers, uECC_secp256r1()) ? 0 : PTLS_ALERT_DECRYPT_ERROR;
}

struct checker { ptls_verify_certificate_t base; struct secure *link; };

static int check_certificate(ptls_verify_certificate_t *self, ptls_t *tls, const char *name,
                             int (**verify)(void *, uint16_t, ptls_iovec_t, ptls_iovec_t), void **verify_data, ptls_iovec_t *certs, size_t count) {
    struct secure *link = ((struct checker *)self)->link;
    size_t i;
    (void)tls, (void)name;
    link->wrong_server = TRUE;
    if (!count || certs[0].len != link->cert_size || memcmp(certs[0].base, link->cert, link->cert_size)) return PTLS_ALERT_BAD_CERTIFICATE;
    for (i = 0; i + sizeof P256_KEY + 64 <= link->cert_size; i++)
        if (!memcmp(link->cert + i, P256_KEY, sizeof P256_KEY)) {
            link->wrong_server = FALSE;
            *verify = check_signature;
            *verify_data = link->cert + i + sizeof P256_KEY;
            return uECC_valid_public_key(link->cert + i + sizeof P256_KEY, uECC_secp256r1()) ? 0 : PTLS_ALERT_BAD_CERTIFICATE;
        }
    return PTLS_ALERT_BAD_CERTIFICATE;
}

/* ---- the connection ---- */

static const uint16_t SIGNATURES[] = {PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256, UINT16_MAX};
static ptls_key_exchange_algorithm_t *EXCHANGES[] = {&ptls_minicrypto_x25519mlkem768, &ptls_minicrypto_x25519, NULL};
static ptls_cipher_suite_t *CIPHERS[] = {&ptls_minicrypto_chacha20poly1305sha256, NULL};
static struct checker checker = {{check_certificate, SIGNATURES}, NULL};
static ptls_context_t context;

static BOOL send_all(SOCKET s, const BYTE *data, size_t size) {
    int done;
    for (; size; data += done, size -= done) if ((done = send(s, (const char *)data, size, 0)) <= 0) return FALSE;
    return TRUE;
}

/* Sends and clears what is in "out". */
static BOOL deliver(struct secure *link, ptls_buffer_t *out) {
    BOOL ok = send_all(link->socket, out->base, out->off);
    ptls_buffer_dispose(out);
    return ok;
}

BOOL secure_start(struct secure *link, SOCKET s) {
    static ptls_iovec_t offer = {(uint8_t *)MAIL_PROTOCOL, sizeof MAIL_PROTOCOL - 1};
    ptls_handshake_properties_t extras;
    BYTE data[4096];
    ptls_buffer_t out;
    struct timeval wait;
    fd_set ready;
    size_t used;
    int size, result;
    context.random_bytes = ptls_minicrypto_random_bytes;
    context.get_time = &ptls_get_time;
    context.key_exchanges = EXCHANGES;
    context.cipher_suites = CIPHERS;
    context.verify_certificate = &checker.base;
    checker.link = link;
    link->socket = s;
    link->wrong_server = FALSE;
    link->early_size = 0;
    if (!(link->tls = ptls_client_new(&context))) return FALSE;
    memset(&extras, 0, sizeof extras);
    extras.client.negotiated_protocols.list = &offer;
    extras.client.negotiated_protocols.count = 1;
    ptls_buffer_init(&out, "", 0);
    result = ptls_handshake(link->tls, &out, NULL, NULL, &extras);
    if (!deliver(link, &out)) return FALSE;
    while (result == PTLS_ERROR_IN_PROGRESS) {
        FD_ZERO(&ready);
        FD_SET(s, &ready);
        wait.tv_sec = 15, wait.tv_usec = 0;
        if (select(0, &ready, NULL, NULL, &wait) <= 0 || (size = recv(s, (char *)data, sizeof data, 0)) <= 0) return FALSE;
        used = size;
        ptls_buffer_init(&out, "", 0);
        result = ptls_handshake(link->tls, &out, data, &used, &extras);
        if (!deliver(link, &out)) return FALSE;
        if (!result && used < (size_t)size) { /* came together with the end of the handshake */
            link->early_size = size - used;
            memcpy(link->early, data + used, link->early_size);
        }
    }
    link->exchange = result ? "" : ptls_get_negotiated_group(link->tls) == PTLS_GROUP_X25519MLKEM768 ? "X25519 + ML-KEM-768" : "X25519";
    link->locks_mail = !result && ptls_get_negotiated_protocol(link->tls) && !strcmp(ptls_get_negotiated_protocol(link->tls), MAIL_PROTOCOL);
    return !result;
}

BOOL secure_write(struct secure *link, const BYTE *data, size_t size) {
    ptls_buffer_t out;
    ptls_buffer_init(&out, "", 0);
    if (ptls_send(link->tls, &out, data, size)) {
        ptls_buffer_dispose(&out);
        return FALSE;
    }
    return deliver(link, &out);
}

/* Decrypts what came from the socket; hands it to "got". */
BOOL secure_read(struct secure *link, const BYTE *data, size_t size, BOOL (*got)(void *owner, const BYTE *data, size_t size), void *owner) {
    ptls_buffer_t out;
    size_t used;
    BOOL ok = TRUE;
    while (ok && size) {
        used = size;
        ptls_buffer_init(&out, "", 0);
        ok = !ptls_receive(link->tls, &out, data, &used) && (!out.off || got(owner, out.base, out.off));
        ptls_buffer_dispose(&out);
        data += used;
        size -= used;
    }
    return ok;
}

void secure_end(struct secure *link) {
    if (link->tls) ptls_free(link->tls);
    link->tls = NULL;
    closesocket(link->socket);
}
