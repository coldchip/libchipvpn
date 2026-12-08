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
#include "noise.h"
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

	return true;
}

uint32_t chipvpn_device_generate_index(chipvpn_device_t *device) {
	for(int i = 0; i < 16; i++) {
		uint32_t index = 0;

		if(!chipvpn_secure_random((uint8_t *)&index, sizeof(index))) {
			return 0;
		}

		if(index == 0) {
			continue;
		}

		if(chipvpn_device_lookup_peer_by_handshake(device, index) != NULL) {
			continue;
		}

		if(chipvpn_device_lookup_peer_by_session(device, NULL, index) != NULL) {
			continue;
		}

		return index;
	}

	return 0;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_pubkey(chipvpn_device_t *device, const uint8_t *public) {
	for(chipvpn_list_node_t *p = chipvpn_list_begin(&device->peers); p != chipvpn_list_end(&device->peers); p = chipvpn_list_next(p)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t*)p;

		if(chipvpn_secure_memcmp(public, peer->config.static_public, sizeof(peer->config.static_public)) == 0) {
			return peer;
		}
	}
	return NULL;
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
	if(session_id == 0) {
		return NULL;
	}

	for(chipvpn_list_node_t *p = chipvpn_list_begin(&device->peers); p != chipvpn_list_end(&device->peers); p = chipvpn_list_next(p)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t*)p;

		if(session_id == peer->handshake.inbound_id) {
			return peer;
		}
	}

	return NULL;
}

chipvpn_peer_t *chipvpn_device_lookup_peer_by_session(chipvpn_device_t *device, chipvpn_noise_session_t **session_out, uint32_t session_id) {
	for(chipvpn_list_node_t *p = chipvpn_list_begin(&device->peers); p != chipvpn_list_end(&device->peers); p = chipvpn_list_next(p)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t*)p;

		chipvpn_noise_session_t *session = chipvpn_noise_lookup_session(&peer->keyring, session_id);
		if(session) {
			if(session_out) {
				*session_out = session;
			}
			return peer;
		}
	}

	return NULL;
}

#define CHIPVPN_DASHBOARD_TOP_PEERS 5

static inline bool chipvpn_peer_is_handshaking(chipvpn_peer_t *peer) {
	return peer->handshake.inbound_id != 0U || SESSION_ACTIVE(&peer->keyring.next);
}

static inline uint64_t chipvpn_peer_total_bytes(chipvpn_peer_t *peer) {
	return (UINT64_MAX - peer->tx < peer->rx) ? UINT64_MAX : (peer->tx + peer->rx);
}

static bool chipvpn_peer_ranks_higher(chipvpn_peer_t *a, chipvpn_peer_t *b) {
	bool a_on = SESSION_ACTIVE(&a->keyring.curr);
	bool b_on = SESSION_ACTIVE(&b->keyring.curr);
	if(a_on != b_on) {
		return a_on;
	}

	bool a_hs = chipvpn_peer_is_handshaking(a);
	bool b_hs = chipvpn_peer_is_handshaking(b);
	if(a_hs != b_hs) {
		return a_hs;
	}

	uint64_t a_bytes = chipvpn_peer_total_bytes(a);
	uint64_t b_bytes = chipvpn_peer_total_bytes(b);
	if(a_bytes != b_bytes) {
		return a_bytes > b_bytes;
	}

	return a->keyring.curr.last_created > b->keyring.curr.last_created;
}

static void chipvpn_peer_format_status_endpoint(chipvpn_peer_t *peer, bool active, bool handshaking, char *out, size_t size) {
	if(active) {
		chipvpn_address_t *ep = (peer->address.type != CHIPVPN_ADDRESS_NONE)
			? &peer->address
			: &peer->config.endpoint;

		if(ep->type != CHIPVPN_ADDRESS_NONE) {
			const char *ip = chipvpn_address_to_char(ep);
			int n = snprintf(
				out,
				size,
				(ep->type == CHIPVPN_ADDRESS_IPV6) ? "[%s]:%u" : "%s:%u",
				ip,
				ep->port
			);
			if(n > 21 && ep->type == CHIPVPN_ADDRESS_IPV6) {
				snprintf(out, size, "[%.11s..]:%u", ip, ep->port);
			}
			return;
		}
		snprintf(out, size, "online");
		return;
	}

	snprintf(out, size, handshaking ? "handshaking" : "offline");
}

static void chipvpn_device_render_dashboard(size_t peer_count, size_t peer_total, uint64_t total_tx, uint64_t total_rx, uint64_t start_tick, chipvpn_peer_t **top, size_t top_count) {
	uint64_t now        = chipvpn_get_tick();
	uint64_t uptime_sec = (now - start_tick) / 1000ULL;

	unsigned int hrs    = (unsigned int)(uptime_sec / 3600ULL);
	unsigned int mins   = (unsigned int)((uptime_sec % 3600ULL) / 60ULL);
	unsigned int secs   = (unsigned int)(uptime_sec % 60ULL);

	char tx_buf[32];
	char rx_buf[32];
	char dash[2048];
	size_t pos = 0;
	int n = snprintf(
		dash,
		sizeof(dash),
		"\x1b[90m╭──────────────────────────────────────────────────────────────────────────────╮\x1b[0m\x1b[K\n"
	);
	if(n > 0) {
		pos = ((size_t)n < sizeof(dash)) ? (size_t)n : (sizeof(dash) - 1);
	}

	if(top_count > 0 && pos < sizeof(dash) - 1) {
		n = snprintf(
			dash + pos,
			sizeof(dash) - pos,
			"\x1b[90m│ %-2s    %-16s  %-21s  %10s  %10s  %5s │\x1b[0m\x1b[K\n"
			"\x1b[90m├──────────────────────────────────────────────────────────────────────────────┤\x1b[0m\x1b[K\n",
			"#", "PEER", "ENDPOINT", "TX", "RX", "HS"
		);
		if(n > 0) {
			size_t rem = sizeof(dash) - pos - 1;
			pos += ((size_t)n < rem) ? (size_t)n : rem;
		}
	}

	for(size_t i = 0; i < top_count && pos < sizeof(dash) - 1; i++) {
		chipvpn_peer_t *peer = top[i];
		bool active      = SESSION_ACTIVE(&peer->keyring.curr);
		bool handshaking = !active && chipvpn_peer_is_handshaking(peer);

		char pub_b64[64] = {0};
		char pub_short[24];
		char hs_buf[32]  = "-";
		char ep_buf[32];
		b64_encode(peer->config.static_public, CURVE25519_KEY_SIZE, (uint8_t *)pub_b64);
		snprintf(pub_short, sizeof(pub_short), "%.8s..%.6s", pub_b64, pub_b64 + 38);

		chipvpn_peer_format_status_endpoint(peer, active, handshaking, ep_buf, sizeof(ep_buf));

		snprintf(tx_buf, sizeof(tx_buf), "%s", chipvpn_format_bytes(peer->tx));
		snprintf(rx_buf, sizeof(rx_buf), "%s", chipvpn_format_bytes(peer->rx));

		if(active) {
			snprintf(hs_buf, sizeof(hs_buf), "%llus", (unsigned long long)((now - peer->keyring.curr.last_created) / 1000ULL));
		}

		if(active || handshaking) {
			const char *led = active ? "\x1b[1;32m●\x1b[0m" : "\x1b[1;33m◌\x1b[0m";
			n = snprintf(
				dash + pos,
				sizeof(dash) - pos,
				"\x1b[90m│ %zu.\x1b[0m %s  %-16s  %-21.21s  %10s  %10s  \x1b[90m%5s │\x1b[0m\x1b[K\n",
				i + 1, led, pub_short, ep_buf, tx_buf, rx_buf, hs_buf
			);
		} else {
			n = snprintf(
				dash + pos,
				sizeof(dash) - pos,
				"\x1b[90m│ %zu. ○  %-16s  %-21.21s  %10s  %10s  %5s │\x1b[0m\x1b[K\n",
				i + 1, pub_short, ep_buf, tx_buf, rx_buf, hs_buf
			);
		}

		if(n <= 0) {
			break;
		}

		size_t rem = sizeof(dash) - pos - 1;
		pos += ((size_t)n < rem) ? (size_t)n : rem;
	}

	if(top_count > 0 && pos < sizeof(dash) - 1) {
		n = snprintf(
			dash + pos,
			sizeof(dash) - pos,
			"\x1b[90m├──────────────────────────────────────────────────────────────────────────────┤\x1b[0m\x1b[K\n"
		);
		if(n > 0) {
			size_t rem = sizeof(dash) - pos - 1;
			pos += ((size_t)n < rem) ? (size_t)n : rem;
		}
	}

	if(pos < sizeof(dash) - 1) {
		snprintf(tx_buf, sizeof(tx_buf), "%s", chipvpn_format_bytes(total_tx));
		snprintf(rx_buf, sizeof(rx_buf), "%s", chipvpn_format_bytes(total_rx));

		const char *top_tag = (peer_total > CHIPVPN_DASHBOARD_TOP_PEERS) ? " (top 5)" : "";

		int cols = snprintf(
			NULL,
			0,
			"%zu/%zu online%s  .  tx %s  .  rx %s  .  up %02u:%02u:%02u",
			peer_count, peer_total, top_tag, tx_buf, rx_buf, hrs, mins, secs
		);
		int pad = (cols > 0 && cols < 77) ? (77 - cols) : 1;

		n = snprintf(
			dash + pos,
			sizeof(dash) - pos,
			"\x1b[90m│\x1b[0m \x1b[1m%zu/%zu\x1b[0m \x1b[90monline%s  ·  tx\x1b[0m \x1b[1m%s\x1b[0m  \x1b[90m·  rx\x1b[0m \x1b[1m%s\x1b[0m  \x1b[90m·  up\x1b[0m \x1b[1m%02u:%02u:%02u\x1b[0m%*s\x1b[90m│\x1b[0m\x1b[K\n"
			"\x1b[90m╰──────────────────────────────────────────────────────────────────────────────╯\x1b[0m\x1b[K",
			peer_count, peer_total, top_tag, tx_buf, rx_buf, hrs, mins, secs, pad, ""
		);
	}

	if(n <= 0 && pos == 0) {
		return;
	}

	chipvpn_log_status("%s", dash);
}

void chipvpn_device_service_peer(chipvpn_device_t *device, chipvpn_udp_t *udp) {
	static uint64_t last_service = 0ULL;
	static uint64_t start_tick   = 0ULL;

	uint64_t now = chipvpn_get_tick();

	if(!GTEQ(now, last_service + 500ULL)) {
		return;
	}

	if(start_tick == 0ULL) {
		start_tick = now;
	}

	last_service = now;

	const bool show_status = chipvpn_log_status_enabled();
	size_t peer_count = 0;
	size_t peer_total = 0;
	uint64_t total_rx = 0ULL;
	uint64_t total_tx = 0ULL;
	chipvpn_peer_t *top[CHIPVPN_DASHBOARD_TOP_PEERS] = {0};
	size_t top_count = 0;

	chipvpn_list_node_t *p = chipvpn_list_begin(&device->peers);

	while(p != chipvpn_list_end(&device->peers)) {
		chipvpn_peer_t *peer = (chipvpn_peer_t*)p;
		p = chipvpn_list_next(p);

		if(!chipvpn_peer_service(peer, device, udp)) {
			chipvpn_list_remove(&peer->node);
			chipvpn_peer_free(peer);
			continue;
		}

		if(show_status) {
			peer_count += SESSION_ACTIVE(&peer->keyring.curr);
			peer_total++;
			total_rx += peer->rx;
			total_tx += peer->tx;

			size_t slot = top_count;
			if(slot < CHIPVPN_DASHBOARD_TOP_PEERS) {
				top_count++;
			} else if(!chipvpn_peer_ranks_higher(peer, top[CHIPVPN_DASHBOARD_TOP_PEERS - 1])) {
				slot = CHIPVPN_DASHBOARD_TOP_PEERS;
			} else {
				slot = CHIPVPN_DASHBOARD_TOP_PEERS - 1;
			}

			if(slot < CHIPVPN_DASHBOARD_TOP_PEERS) {
				while(slot > 0 && chipvpn_peer_ranks_higher(peer, top[slot - 1])) {
					top[slot] = top[slot - 1];
					slot--;
				}
				top[slot] = peer;
			}
		}
	}

	if(show_status) {
		chipvpn_device_render_dashboard(
			peer_count,
			peer_total,
			total_tx,
			total_rx,
			start_tick,
			top,
			top_count
		);
	}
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
		chipvpn_peer_t *peer = (chipvpn_peer_t*)chipvpn_list_remove(chipvpn_list_begin(&device->peers));
		chipvpn_peer_free(peer);
	}

	chipvpn_device_set_disabled(device);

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