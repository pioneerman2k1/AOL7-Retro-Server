#define MAIL_PROTOCOL "aol7-private"

struct secure {
    ptls_t *tls;
    SOCKET socket;
    BYTE cert[4096];     /* the only certificate that is accepted */
    size_t cert_size;
    BOOL wrong_server;   /* after a failed start: another certificate */
    BOOL locks_mail;     /* the server knows about locked mail (mail98.c) */
    const char *exchange; /* how the keys were agreed */
    BYTE early[4096];    /* data that came along with the handshake: give it to secure_read first */
    size_t early_size;
};
void secure_stir(const void *more, size_t size);
size_t secure_certificate(const char *text, BYTE *to, size_t room);
BOOL secure_start(struct secure *link, SOCKET s);
BOOL secure_write(struct secure *link, const BYTE *data, size_t size);
BOOL secure_read(struct secure *link, const BYTE *data, size_t size, BOOL (*got)(void *owner, const BYTE *data, size_t size), void *owner);
void secure_end(struct secure *link);
