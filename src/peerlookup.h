#ifndef PEERLOOKUP_H
#define PEERLOOKUP_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include "list.h"

/* number of buckets as a power of two, same sizes as the wireguard kernel module */
#define CHIPVPN_PUBKEY_HASHTABLE_BITS 11U
#define CHIPVPN_INDEX_HASHTABLE_BITS  13U

/* a peer holds an index in its handshake and each of its 3 sessions, plus the one being generated */
#define CHIPVPN_PEER_MAX_INDEXES 5U

typedef struct chipvpn_peer chipvpn_peer_t;

/* chained hashtable, the entries are embedded in the peer */
typedef struct {
	chipvpn_list_t *buckets;
	uint32_t mask;
} chipvpn_hashtable_t;

typedef struct {
	chipvpn_list_node_t node;
	chipvpn_peer_t *peer;
	/* the full hash, the bucket is its low bits */
	uint32_t hash;
	bool linked;
} chipvpn_hashtable_entry_t;

/* peers by public key */
typedef struct {
	chipvpn_hashtable_t table;
	/* random key for the bucket hash, so chosen public keys can't be made to land in one bucket */
	uint8_t key[16];
} chipvpn_pubkey_hashtable_t;

/* peers by the index of their handshake or sessions, the hash of an index is the index itself */
typedef struct {
	chipvpn_hashtable_t table;
} chipvpn_index_hashtable_t;

bool            chipvpn_hashtable_init(chipvpn_hashtable_t *table, unsigned int bits);
void            chipvpn_hashtable_link(chipvpn_hashtable_t *table, chipvpn_hashtable_entry_t *entry, chipvpn_peer_t *peer, uint32_t hash);
void            chipvpn_hashtable_unlink(chipvpn_hashtable_entry_t *entry);
chipvpn_list_t *chipvpn_hashtable_bucket(chipvpn_hashtable_t *table, uint32_t hash);
void            chipvpn_hashtable_cleanup(chipvpn_hashtable_t *table);

bool            chipvpn_pubkey_hashtable_init(chipvpn_pubkey_hashtable_t *table);
void            chipvpn_pubkey_hashtable_add(chipvpn_pubkey_hashtable_t *table, chipvpn_peer_t *peer);
void            chipvpn_pubkey_hashtable_remove(chipvpn_pubkey_hashtable_t *table, chipvpn_peer_t *peer);
chipvpn_peer_t *chipvpn_pubkey_hashtable_lookup(chipvpn_pubkey_hashtable_t *table, const uint8_t *public);
void            chipvpn_pubkey_hashtable_cleanup(chipvpn_pubkey_hashtable_t *table);

bool            chipvpn_index_hashtable_init(chipvpn_index_hashtable_t *table);
uint32_t        chipvpn_index_hashtable_insert(chipvpn_index_hashtable_t *table, chipvpn_peer_t *peer);
void            chipvpn_index_hashtable_remove_peer(chipvpn_index_hashtable_t *table, chipvpn_peer_t *peer);
chipvpn_peer_t *chipvpn_index_hashtable_lookup(chipvpn_index_hashtable_t *table, uint32_t index);
void            chipvpn_index_hashtable_cleanup(chipvpn_index_hashtable_t *table);

#ifdef __cplusplus
}
#endif

#endif
