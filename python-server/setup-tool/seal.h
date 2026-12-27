/* Locks a mail so that only its receivers can open it. See seal.c. */
#include "salsa20.h"
#include "hmac.h"
#define SEED_SIZE 96            /* a member's secret: this is what the key file holds */
#define PUBLIC_SIZE (1184 + 32) /* ML-KEM-768, X25519 */
#define BOX_SIZE (1088 + 32 + 32 + 16)
#define SUBJECT_ROOM 200
#define HEAD_SIZE (1 + 32 + SUBJECT_ROOM + 16 + 32)
#define TAG_SIZE 16

struct member_key { BYTE seed[SEED_SIZE], open[PUBLIC_SIZE], decapsulate[2400]; };

/* Works out the rest from the seed. */
BOOL key_from_seed(struct member_key *key);
/* Makes the message's own key, its head and the locked text ("size" plus TAG_SIZE bytes). */
void seal_message(const struct member_key *sender, const char subject[SUBJECT_ROOM], const BYTE *text, size_t size,
                  BYTE message_key[32], BYTE head[HEAD_SIZE], BYTE *locked);
/* Locks the message's key for one receiver. */
BOOL seal_box(const struct member_key *sender, const BYTE receiver[PUBLIC_SIZE], const BYTE head[HEAD_SIZE], const BYTE message_key[32],
              BYTE box[BOX_SIZE]);
/* Opens the box and the subject. FALSE if anything was changed, or it is for somebody else. */
BOOL open_box(const struct member_key *me, const BYTE head[HEAD_SIZE], const BYTE box[BOX_SIZE], BYTE message_key[32], char subject[SUBJECT_ROOM]);
/* Opens the text of a message whose box was opened, sent by the owner of this key. */
BOOL open_text(const BYTE sender[PUBLIC_SIZE], const BYTE head[HEAD_SIZE], const BYTE message_key[32], const BYTE *locked, size_t size, BYTE *text);

/* A file attached to a message. Its name is locked with the message's key, its bytes one after the other
   with a key made from that, and the tag at the end shows whether all of them are the right ones. */
#define FILE_NAME_ROOM 128
#define FILE_TAG_SIZE 32
struct file_lock { cf_chacha20_ctx stream; cf_hmac_ctx check; };
void file_name_lock(const BYTE message_key[32], const char name[FILE_NAME_ROOM], BYTE locked[FILE_NAME_ROOM + TAG_SIZE]);
BOOL file_name_open(const BYTE message_key[32], const BYTE locked[FILE_NAME_ROOM + TAG_SIZE], char name[FILE_NAME_ROOM]);
void file_start(struct file_lock *f, const BYTE message_key[32]);
void file_lock(struct file_lock *f, BYTE *data, size_t size);
void file_open(struct file_lock *f, BYTE *data, size_t size);
void file_end(struct file_lock *f, BYTE tag[FILE_TAG_SIZE]);
