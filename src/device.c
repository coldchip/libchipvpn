#include "device.h"
#include "peer.h"
#include "noise.h"
#include "cookie.h"
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "chipvpn.h"
#include "address.h"
#include "util.h"
#include "base64.h"
#include "log.h"
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <linux/ipv6.h>
#include <errno.h>

bool chipvpn_device_init(chipvpn_device_t *device) {
	chipvpn_secure_zero(device, sizeof(*device));

	int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if(fd < 0) {
		return false;
	}

	struct ifreq ifr = {0};
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI;

	if(ioctl(fd, TUNSETIFF, &ifr) < 0) {
		close(fd);
		return false;
	}

	memset(device->dev, 0, sizeof(device->dev));
	memcpy(device->dev, ifr.ifr_name, IFNAMSIZ - 1);

	if(!chipvpn_device_set_mtu(device, 1420)) {
		close(fd);
		return false;
	}

	device->fd       = fd;
	device->postup   = NULL;
	device->postdown = NULL;
	chipvpn_list_clear(&device->peers);

	if(!chipvpn_queue_init(&device->tx_queue, 4)) {
		close(fd);
		return false;
	}

	if(!chipvpn_queue_init(&device->rx_queue, 4)) {
		chipvpn_queue_cleanup(&device->tx_queue);
		close(fd);
		return false;
	}

	/* init ratelimit */
	if(!chipvpn_ratelimit_init(&device->ratelimit)) {
		chipvpn_queue_cleanup(&device->tx_queue);
		chipvpn_queue_cleanup(&device->rx_queue);
		close(fd);
		return false;
	}

	/* init peer lookup tables */
	if(!chipvpn_pubkey_hashtable_init(&device->pubkey_hashtable)) {
		chipvpn_ratelimit_cleanup(&device->ratelimit);
		chipvpn_queue_cleanup(&device->tx_queue);
		chipvpn_queue_cleanup(&device->rx_queue);
		close(fd);
		return false;
	}

	if(!chipvpn_index_hashtable_init(&device->index_hashtable)) {
		chipvpn_pubkey_hashtable_cleanup(&device->pubkey_hashtable);
		chipvpn_ratelimit_cleanup(&device->ratelimit);
		chipvpn_queue_cleanup(&device->tx_queue);
		chipvpn_queue_cleanup(&device->rx_queue);
		close(fd);
		return false;
	}

	return true;
}

void chipvpn_device_add_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	chipvpn_list_insert(chipvpn_list_end(&device->peers), peer);
	chipvpn_pubkey_hashtable_add(&device->pubkey_hashtable, peer);
}

/* unlink the peer from the device, the caller frees it */
void chipvpn_device_remove_peer(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	chipvpn_index_hashtable_remove_peer(&device->index_hashtable, peer);
	chipvpn_pubkey_hashtable_remove(&device->pubkey_hashtable, peer);
	chipvpn_list_remove(&peer->node);
}

bool chipvpn_device_set_peer_public_key(chipvpn_device_t *device, chipvpn_peer_t *peer, const char *key) {
	/* the peer is filed under its public key, so re-file it under the new one */
	chipvpn_pubkey_hashtable_remove(&device->pubkey_hashtable, peer);
	bool ok = chipvpn_peer_set_public_key(peer, key);
	chipvpn_pubkey_hashtable_add(&device->pubkey_hashtable, peer);

	return ok;
}

/* generate a unique index and give it to the peer */
uint32_t chipvpn_device_generate_index(chipvpn_device_t *device, chipvpn_peer_t *peer) {
	return chipvpn_index_hashtable_insert(&device->index_hashtable, peer);
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_pubkey(chipvpn_device_t *device, const uint8_t *public) {
	return chipvpn_pubkey_hashtable_lookup(&device->pubkey_hashtable, public);
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_ip(chipvpn_device_t *device, chipvpn_address_t *address) {
	for(chipvpn_list_node_t *p = chipvpn_list_begin(&device->peers); p != chipvpn_list_end(&device->peers); p = chipvpn_list_next(p)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t*)p;

		if(chipvpn_peer_allowip_match(peer, address)) {
			return peer;
		}
	}
	return NULL;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_handshake(chipvpn_device_t *device, uint32_t session_id) {
	chipvpn_peer_t *peer = chipvpn_index_hashtable_lookup(&device->index_hashtable, session_id);
	if(!peer) {
		return NULL;
	}

	/* the index may have moved on to a session, or been replaced */
	if(session_id != peer->handshake.inbound_id) {
		return NULL;
	}

	return peer;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_session(chipvpn_device_t *device, chipvpn_peer_session_t **session, uint32_t session_id) {
	chipvpn_peer_t *peer = chipvpn_index_hashtable_lookup(&device->index_hashtable, session_id);
	if(!peer) {
		return NULL;
	}

	/* find which of the peer's sessions holds the index */
	if(session_id == peer->prev_session.inbound.id && SESSION_ACTIVE(&peer->prev_session)) {
		if(session) {
			*session = &peer->prev_session;
		}
		return peer;
	}

	if(session_id == peer->session.inbound.id && SESSION_ACTIVE(&peer->session)) {
		if(session) {
			*session = &peer->session;
		}
		return peer;
	}

	if(session_id == peer->next_session.inbound.id && SESSION_ACTIVE(&peer->next_session)) {
		if(session) {
			*session = &peer->next_session;
		}
		return peer;
	}

	return NULL;
}

void chipvpn_device_peer_service(chipvpn_device_t *device, chipvpn_udp_t *udp) {
	static uint64_t last_service = 0ULL;

	if(GTEQ(chipvpn_get_tick(), last_service + 500ULL)) {
		last_service = chipvpn_get_tick();

		chipvpn_list_node_t *p = chipvpn_list_begin(&device->peers);

		while(p != chipvpn_list_end(&device->peers)) {
			chipvpn_peer_t *peer = (chipvpn_peer_t*)p;

			p = chipvpn_list_next(p);

			if(!chipvpn_peer_service(peer, device, udp)) {
				chipvpn_device_remove_peer(device, peer);
				chipvpn_peer_free(peer);
				continue;
			}
		}
	}
}

bool chipvpn_device_send_cookie(chipvpn_device_t *device, chipvpn_udp_t *udp, uint32_t receiver_index, const uint8_t *mac1, chipvpn_address_t *address) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue)) {
		return false;
	}

	chipvpn_packet_cookie_t packet;
	if(chipvpn_cookie_produce(device, &packet, receiver_index, mac1, address) != CHIPVPN_COOKIE_OK) {
		return false;
	}

	return chipvpn_queue_push(&udp->tx_queue, &packet, sizeof(packet), address) > 0;
}

bool chipvpn_device_set_postup(chipvpn_device_t *device, const char *command) {
	if(device->postup) {
		free(device->postup);
	}

	device->postup = chipvpn_strdup(command);

	if(!device->postup) {
		return false;
	}
	return true;
}

bool chipvpn_device_set_postdown(chipvpn_device_t *device, const char *command) {
	if(device->postdown) {
		free(device->postdown);
	}

	device->postdown = chipvpn_strdup(command);

	if(!device->postdown) {
		return false;
	}
	return true;
}

bool chipvpn_device_set_name(chipvpn_device_t *device, const char *name) {
	size_t len = strlen(name);
	if(len == 0 || len >= IFNAMSIZ) {
		return false;
	}

	struct ifreq ifr = {0};

	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);
	memcpy(ifr.ifr_newname, name, len);

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	int result = ioctl(fd, SIOCSIFNAME, &ifr);

	close(fd);

	if(result < 0) {
		return false;
	}

	memset(device->dev, 0, sizeof(device->dev));
	memcpy(device->dev, name, len);
	return true;
}

bool chipvpn_device_set_address(chipvpn_device_t *device, chipvpn_address_t *network) {
	int domain;

	switch(network->type) {
		case CHIPVPN_ADDRESS_IPV4: {
			if(network->prefix > 32) {
				return false;
			}
			domain = AF_INET;
		}
		break;
		case CHIPVPN_ADDRESS_IPV6: {
			if(network->prefix > 128) {
				return false;
			}
			domain = AF_INET6;
		}
		break;
		default:
			return false;
	}

	struct ifreq ifr = {0};
	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);

	int fd = socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	bool success = false;

	if(network->type == CHIPVPN_ADDRESS_IPV4) {
		struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;

		sa->sin_family = AF_INET;
		sa->sin_addr.s_addr = network->ipv4;

		if(ioctl(fd, SIOCSIFADDR, &ifr) == 0) {
			uint32_t mask = network->prefix == 0 ? 0 : UINT32_MAX << (32U - network->prefix);

			sa->sin_addr.s_addr = htonl(mask);
			success = ioctl(fd, SIOCSIFNETMASK, &ifr) == 0;
		}
	} else {
		if(ioctl(fd, SIOCGIFINDEX, &ifr) == 0) {
			struct in6_ifreq ifr6 = {0};
			ifr6.ifr6_prefixlen = network->prefix;
			ifr6.ifr6_ifindex   = ifr.ifr_ifindex;
			memcpy(&ifr6.ifr6_addr, network->ipv6, sizeof(ifr6.ifr6_addr));

			success = ioctl(fd, SIOCSIFADDR, &ifr6) == 0;
		}
	}

	close(fd);
	return success;
}

bool chipvpn_device_set_mtu(chipvpn_device_t *device, int mtu) {
	if(CHACHA20_POLY1305_ENC_LEN(mtu) + sizeof(chipvpn_packet_data_t) > QUEUE_ENTRY_SIZE) {
		return false;
	}

	struct ifreq ifr = {0};
	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);
	ifr.ifr_mtu = mtu;

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	bool success = ioctl(fd, SIOCSIFMTU, &ifr) == 0;
	close(fd);

	if(success) {
		device->mtu = mtu;
	}

	return success;
}


bool chipvpn_device_set_txqueuelen(chipvpn_device_t *device, int qlen) {
	struct ifreq ifr = {0};
	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);
	ifr.ifr_qlen = qlen;

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	bool success = ioctl(fd, SIOCSIFTXQLEN, &ifr) == 0;
	close(fd);

	return success;
}

bool chipvpn_device_toggle(chipvpn_device_t *device, bool enable) {
	struct ifreq ifr = {0};
	memcpy(ifr.ifr_name, device->dev, IFNAMSIZ - 1);

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return false;
	}

	if(ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		close(fd);
		return false;
	}

	bool is_enabled = (ifr.ifr_flags & IFF_UP) != 0;
	if(is_enabled == enable) {
		close(fd);
		return true;
	}

	if(enable) {
		ifr.ifr_flags |= IFF_UP;
	} else {
		ifr.ifr_flags &= (short)~IFF_UP;
	}

	bool success = ioctl(fd, SIOCSIFFLAGS, &ifr) == 0;
	close(fd);

	return success;
}


static void chipvpn_device_run_hook(const char *cmd) {
	if(!cmd || !*cmd) {
		return;
	}

	if(chipvpn_run_command(cmd)) {
		LOG_INFO("[shell] %s\n", cmd);
	} else {
		LOG_ERR("[shell] failed: %s\n", cmd);
	}
}

bool chipvpn_device_set_enabled(chipvpn_device_t *device) {
	if(!chipvpn_device_toggle(device, true)) {
		return false;
	}

	chipvpn_device_run_hook(device->postup);

	return true;
}

bool chipvpn_device_set_disabled(chipvpn_device_t *device) {
	chipvpn_device_run_hook(device->postdown);

	if(!chipvpn_device_toggle(device, false)) {
		return false;
	}

	return true;
}

bool chipvpn_device_set_private_key(chipvpn_device_t *device, const char *key) {
	if(strlen(key) != 44) {
		return false;
	}

	if(b64_decode((const uint8_t*)key, strlen(key), device->static_private) != CURVE25519_KEY_SIZE) {
		return false;
	}

	device->static_private[0] &= 248;
	device->static_private[31] = (device->static_private[31] & 127) | 64;

	const uint8_t basepoint[CURVE25519_KEY_SIZE] = {9};
	return curve25519(device->static_public, device->static_private, basepoint);
}

static inline bool chipvpn_device_raw_read(chipvpn_device_t *device, chipvpn_queue_entry_t *entry) {
	ssize_t r = read(device->fd, entry->buffer, sizeof(entry->buffer));
	if(r <= 0) {
		return false;
	}

	entry->size = (uint16_t)r;

	return true;
}

static inline bool chipvpn_device_raw_write(chipvpn_device_t *device, chipvpn_queue_entry_t *entry) {
	ssize_t w = write(device->fd, entry->buffer, entry->size);
	if(w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
		return false;
	}

	entry->size = 0u;

	return true;
}

void chipvpn_device_preselect(chipvpn_device_t *device, fd_set *rdset, fd_set *wdset, int *max) {
	if(chipvpn_queue_push_acquire(&device->rx_queue)) FD_SET(device->fd, rdset); else FD_CLR(device->fd, rdset);
	if(chipvpn_queue_pop_acquire(&device->tx_queue))  FD_SET(device->fd, wdset); else FD_CLR(device->fd, wdset);
	*max = device->fd;
}

void chipvpn_device_postselect(chipvpn_device_t *device, fd_set *rdset, fd_set *wdset) {
	if(FD_ISSET(device->fd, rdset)) {
		chipvpn_queue_entry_t *entry = chipvpn_queue_push_acquire(&device->rx_queue);
		if(entry && chipvpn_device_raw_read(device, entry)) {
			chipvpn_queue_push_commit(&device->rx_queue);
		}
	}

	if(FD_ISSET(device->fd, wdset)) {
		chipvpn_queue_entry_t *entry = chipvpn_queue_pop_acquire(&device->tx_queue);
		if(entry && chipvpn_device_raw_write(device, entry)) {
			chipvpn_queue_pop_commit(&device->tx_queue);
		}
	}
}

void chipvpn_device_cleanup(chipvpn_device_t *device) {
	while(!chipvpn_list_empty(&device->peers)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t*)chipvpn_list_front(&device->peers);
		chipvpn_device_remove_peer(device, peer);
		chipvpn_peer_free(peer);
	}

	chipvpn_device_set_disabled(device);

	chipvpn_index_hashtable_cleanup(&device->index_hashtable);
	chipvpn_pubkey_hashtable_cleanup(&device->pubkey_hashtable);

	chipvpn_ratelimit_cleanup(&device->ratelimit);

	chipvpn_queue_cleanup(&device->tx_queue);
	chipvpn_queue_cleanup(&device->rx_queue);

	close(device->fd);

	if(device->postup) {
		free(device->postup);
	}

	if(device->postdown) {
		free(device->postdown);
	}

	chipvpn_secure_zero(device, sizeof(*device));
}