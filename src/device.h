#ifndef DEVICE_H
#define DEVICE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <sys/select.h>
#include <sys/ioctl.h>
#include "address.h"
#include "list.h"
#include "udp.h"
#include "curve25519.h"
#include "blake2s.h"
#include <netinet/in.h>
#include <net/if.h>
#include "queue.h"
#include "ratelimit.h"
#include "peerlookup.h"

#ifdef __linux__
#define IFF_TUN 0x0001
#define IFF_NO_PI 0x1000
#define TUNSETIFF _IOW('T', 202, int)
#define TUNSETPERSIST _IOW('T', 203, int)
#endif

typedef struct chipvpn_peer chipvpn_peer_t;
typedef struct chipvpn_peer_session chipvpn_peer_session_t;

typedef struct {
	chipvpn_list_node_t node;
	int fd;
	char dev[IF_NAMESIZE];
	int mtu;
	
	chipvpn_list_t peers;

	/* peers by public key, and by the indexes of their handshakes and sessions */
	chipvpn_pubkey_hashtable_t pubkey_hashtable;
	chipvpn_index_hashtable_t index_hashtable;

	uint8_t static_public[CURVE25519_KEY_SIZE];
	uint8_t static_private[CURVE25519_KEY_SIZE];

	/* secret used to make cookies, rotated every CHIPVPN_COOKIE_MAX_AGE */
	struct {
		/* last timestamp when secret was generated */
		uint64_t last_created;
		uint8_t secret[BLAKE2S_HASH_SIZE];
	} cookie;

	chipvpn_queue_t tx_queue;
	chipvpn_queue_t rx_queue;

	chipvpn_ratelimit_t ratelimit;

	char *postup;
	char *postdown;
} chipvpn_device_t;

bool                    chipvpn_device_init(chipvpn_device_t *device);

void                    chipvpn_device_add_peer(chipvpn_device_t *device, chipvpn_peer_t *peer);
void                    chipvpn_device_remove_peer(chipvpn_device_t *device, chipvpn_peer_t *peer);
bool                    chipvpn_device_set_peer_public_key(chipvpn_device_t *device, chipvpn_peer_t *peer, const char *key);

uint32_t                chipvpn_device_generate_index(chipvpn_device_t *device, chipvpn_peer_t *peer);

chipvpn_peer_t         *chipvpn_device_lookup_peer_by_pubkey(chipvpn_device_t *device, const uint8_t *public);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_ip(chipvpn_device_t *device, chipvpn_address_t *address);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_handshake(chipvpn_device_t *device, uint32_t session_id);
chipvpn_peer_t         *chipvpn_device_lookup_peer_by_session(chipvpn_device_t *device, chipvpn_peer_session_t **session, uint32_t session_id);

void                    chipvpn_device_peer_service(chipvpn_device_t *device, chipvpn_udp_t *udp);

bool                    chipvpn_device_send_cookie(chipvpn_device_t *device, chipvpn_udp_t *udp, uint32_t receiver_index, const uint8_t *mac1, chipvpn_address_t *address);

bool                    chipvpn_device_set_postup(chipvpn_device_t *device, const char *command);
bool                    chipvpn_device_set_postdown(chipvpn_device_t *device, const char *command);

bool                    chipvpn_device_set_name(chipvpn_device_t *device, const char *name);
bool                    chipvpn_device_set_address(chipvpn_device_t *device, chipvpn_address_t *network);
bool                    chipvpn_device_set_mtu(chipvpn_device_t *device, int mtu);
bool                    chipvpn_device_set_txqueuelen(chipvpn_device_t *device, int qlen);
bool                    chipvpn_device_toggle(chipvpn_device_t *device, bool enable);
bool                    chipvpn_device_set_enabled(chipvpn_device_t *device);
bool                    chipvpn_device_set_disabled(chipvpn_device_t *device);
bool                    chipvpn_device_set_private_key(chipvpn_device_t *device, const char *key);

void                    chipvpn_device_preselect(chipvpn_device_t *device, fd_set *rdset, fd_set *wdset, int *max);
void                    chipvpn_device_postselect(chipvpn_device_t *device, fd_set *rdset, fd_set *wdset);

void                    chipvpn_device_cleanup(chipvpn_device_t *device);

#ifdef __cplusplus
}
#endif

#endif