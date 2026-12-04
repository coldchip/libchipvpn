#include <stdlib.h>
#include <string.h>
#include "peerlookup.h"
#include "peer.h"
#include "blake2s.h"
#include "util.h"

#define CHIPVPN_PUBKEY_HASHTABLE_SIZE (1U << CHIPVPN_PUBKEY_HASHTABLE_BITS)
#define CHIPVPN_INDEX_HASHTABLE_SIZE  (1U << CHIPVPN_INDEX_HASHTABLE_BITS)

static chipvpn_list_t *chipvpn_hashtable_alloc(size_t size) {
	chipvpn_list_t *buckets = malloc(size * sizeof(chipvpn_list_t));
	if(!buckets) {
		return NULL;
	}

	for(size_t i = 0; i < size; i++) {
		chipvpn_list_clear(&buckets[i]);
	}

	return buckets;
}

static chipvpn_list_t *chipvpn_pubkey_hashtable_bucket(chipvpn_pubkey_hashtable_t *table, const uint8_t *public) {
	uint32_t hash = 0;

	/* keyed hash, so the bucket of a public key can't be predicted without the table key */
	blake2s(&hash, sizeof(hash), table->key, sizeof(table->key), public, CURVE25519_KEY_SIZE);

	return &table->buckets[hash & (CHIPVPN_PUBKEY_HASHTABLE_SIZE - 1)];
}

bool chipvpn_pubkey_hashtable_init(chipvpn_pubkey_hashtable_t *table) {
	table->buckets = chipvpn_hashtable_alloc(CHIPVPN_PUBKEY_HASHTABLE_SIZE);
	if(!table->buckets) {
		return false;
	}

	if(!chipvpn_secure_random(table->key, sizeof(table->key))) {
		free(table->buckets);
		table->buckets = NULL;
		return false;
	}

	return true;
}

/* the peer is filed under its current public key, so remove and add it again when the key changes */
void chipvpn_pubkey_hashtable_add(chipvpn_pubkey_hashtable_t *table, chipvpn_peer_t *peer) {
	chipvpn_pubkey_hashtable_entry_t *entry = &peer->pubkey_entry;
	if(entry->linked) {
		return;
	}

	entry->peer = peer;
	chipvpn_list_insert(chipvpn_list_end(chipvpn_pubkey_hashtable_bucket(table, peer->config.static_public)), entry);
	entry->linked = true;
}

void chipvpn_pubkey_hashtable_remove(chipvpn_pubkey_hashtable_t *table, chipvpn_peer_t *peer) {
	(void)table;

	chipvpn_pubkey_hashtable_entry_t *entry = &peer->pubkey_entry;
	if(!entry->linked) {
		return;
	}

	chipvpn_list_remove(&entry->node);
	entry->linked = false;
}

chipvpn_peer_t *chipvpn_pubkey_hashtable_lookup(chipvpn_pubkey_hashtable_t *table, const uint8_t *public) {
	chipvpn_list_t *bucket = chipvpn_pubkey_hashtable_bucket(table, public);

	for(chipvpn_list_node_t *p = chipvpn_list_begin(bucket); p != chipvpn_list_end(bucket); p = chipvpn_list_next(p)) {
		chipvpn_pubkey_hashtable_entry_t *entry = (chipvpn_pubkey_hashtable_entry_t*)p;

		if(chipvpn_secure_memcmp(public, entry->peer->config.static_public, CURVE25519_KEY_SIZE) == 0) {
			return entry->peer;
		}
	}

	return NULL;
}

void chipvpn_pubkey_hashtable_cleanup(chipvpn_pubkey_hashtable_t *table) {
	free(table->buckets);
	table->buckets = NULL;
	chipvpn_secure_zero(table->key, sizeof(table->key));
}

static chipvpn_list_t *chipvpn_index_hashtable_bucket(chipvpn_index_hashtable_t *table, uint32_t index) {
	/* indexes are random, so masking off the low bits is enough */
	return &table->buckets[index & (CHIPVPN_INDEX_HASHTABLE_SIZE - 1)];
}

/* true if the index is still held by the peer's handshake or one of its sessions */
static bool chipvpn_index_hashtable_held(chipvpn_peer_t *peer, uint32_t index) {
	return index == peer->handshake.inbound_id ||
	       index == peer->prev_session.inbound.id ||
	       index == peer->session.inbound.id ||
	       index == peer->next_session.inbound.id;
}

bool chipvpn_index_hashtable_init(chipvpn_index_hashtable_t *table) {
	table->buckets = chipvpn_hashtable_alloc(CHIPVPN_INDEX_HASHTABLE_SIZE);
	return table->buckets != NULL;
}

/* generate a unique random index for the peer and file it, returns 0 on failure */
uint32_t chipvpn_index_hashtable_insert(chipvpn_index_hashtable_t *table, chipvpn_peer_t *peer) {
	chipvpn_index_hashtable_entry_t *free_entry = NULL;

	/* unlink indexes the peer no longer holds, because they were replaced or their session was cleared */
	for(size_t i = 0; i < CHIPVPN_PEER_MAX_INDEXES; i++) {
		chipvpn_index_hashtable_entry_t *entry = &peer->indexes[i];

		if(entry->linked && !chipvpn_index_hashtable_held(peer, entry->index)) {
			chipvpn_list_remove(&entry->node);
			entry->linked = false;
		}

		if(!entry->linked && !free_entry) {
			free_entry = entry;
		}
	}

	if(!free_entry) {
		return 0;
	}

	for(int i = 0; i < 16; i++) {
		uint32_t index = 0;

		if(!chipvpn_secure_random((uint8_t*)&index, sizeof(index))) {
			return 0;
		}

		if(index == 0 || chipvpn_index_hashtable_lookup(table, index) != NULL) {
			continue;
		}

		free_entry->peer  = peer;
		free_entry->index = index;
		chipvpn_list_insert(chipvpn_list_end(chipvpn_index_hashtable_bucket(table, index)), free_entry);
		free_entry->linked = true;

		return index;
	}

	return 0;
}

/* unlink all of the peer's indexes, must be called before the peer is freed */
void chipvpn_index_hashtable_remove_peer(chipvpn_index_hashtable_t *table, chipvpn_peer_t *peer) {
	(void)table;

	for(size_t i = 0; i < CHIPVPN_PEER_MAX_INDEXES; i++) {
		chipvpn_index_hashtable_entry_t *entry = &peer->indexes[i];

		if(entry->linked) {
			chipvpn_list_remove(&entry->node);
			entry->linked = false;
		}
	}
}

/* returns the peer the index was given to, the caller checks which handshake or session still holds it */
chipvpn_peer_t *chipvpn_index_hashtable_lookup(chipvpn_index_hashtable_t *table, uint32_t index) {
	if(index == 0) {
		return NULL;
	}

	chipvpn_list_t *bucket = chipvpn_index_hashtable_bucket(table, index);

	for(chipvpn_list_node_t *p = chipvpn_list_begin(bucket); p != chipvpn_list_end(bucket); p = chipvpn_list_next(p)) {
		chipvpn_index_hashtable_entry_t *entry = (chipvpn_index_hashtable_entry_t*)p;

		if(entry->index == index) {
			return entry->peer;
		}
	}

	return NULL;
}

void chipvpn_index_hashtable_cleanup(chipvpn_index_hashtable_t *table) {
	free(table->buckets);
	table->buckets = NULL;
}
