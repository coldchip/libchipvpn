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

/* embedded in the peer, links it into the pubkey hashtable */
typedef struct {
	chipvpn_list_node_t node;
	chipvpn_peer_t *peer;
	bool linked;
} chipvpn_pubkey_hashtable_entry_t;

/* embedded in the peer, links one of its indexes into the index hashtable */
typedef struct {
	chipvpn_list_node_t node;
	chipvpn_peer_t *peer;
	uint32_t index;
	bool linked;
} chipvpn_index_hashtable_entry_t;

typedef struct {
	chipvpn_list_t *buckets;
	/* random key for the bucket hash, so chosen public keys can't be made to land in one bucket */
	uint8_t key[16];
} chipvpn_pubkey_hashtable_t;

typedef struct {
	chipvpn_list_t *buckets;
} chipvpn_index_hashtable_t;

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
