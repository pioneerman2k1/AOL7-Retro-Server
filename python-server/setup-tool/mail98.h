/* Encrypts mail and instant messages between members inside AOL's connection. See mail98.c. */
struct mail;
/* "send" passes bytes on to AOL. NULL if there is not enough memory. */
struct mail *mail_new(struct secure *link, const char *folder, BOOL (*send)(void *owner, const BYTE *data, size_t size), void *owner);
/* AOL said this: passes it on to the server. FALSE to end the connection. */
BOOL mail_from_aol(struct mail *m, const BYTE *data, size_t size);
/* The server said this; for secure_read. */
BOOL mail_from_server(void *mail, const BYTE *data, size_t size);
/* The server disappeared: signs AOL off. TRUE if a member was online. */
BOOL mail_lost(struct mail *m);
/* Has the server said nothing for too long? It speaks every 30 seconds, if it is new enough to. */
BOOL mail_silent(struct mail *m);
void mail_end(struct mail *m);
