#ifndef SECURE_PORT
#define SECURE_PORT 5191
#endif
#define MAX_CERT 4096

/* Reads a server's .crt file. */
BOOL relay_certificate(const char *path, BYTE *cert, size_t *size);
/* The port AOL connects to, or INVALID_SOCKET if it is taken. */
SOCKET relay_open(void);
/* Passes AOL's connections on to the server until AOL is closed. "folder" is AOL's. */
void relay_run(SOCKET listener, const char *folder, const char *address, const BYTE *cert, size_t cert_size);
