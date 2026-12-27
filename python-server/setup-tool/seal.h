/* Locks a mail so that only its receivers can open it. See seal.c. */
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
