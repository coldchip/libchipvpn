#include <stdio.h>
#include "chipvpn.h"
#include "udp.h"
#include "log.h"
#include "device.h"
#include "ipc.h"
#include "config.h"
#include "packet.h"
#include "address.h"
#include "peer.h"
#include "firewall.h"
#include "util.h"
#include "queue.h"
#include "receive.h"
#include "send.h"

bool chipvpn_init(chipvpn_t *vpn, int ipc_fd) {
	/* update cached time */
	chipvpn_update_tick();
	/* init vpn device */
	if(!chipvpn_device_init(&vpn->device)) {
		LOG_ERR("failed to initialize chipvpn tun device\n");
		return false;
	}

	/* init vpn socket */
	if(!chipvpn_udp_init(&vpn->udp)) {
		LOG_ERR("failed to initialize chipvpn udp socket\n");
		return false;
	}

	/* init control socket */
	if(!chipvpn_ipc_init(&vpn->ipc, ipc_fd)) {
		LOG_ERR("failed to initialize chipvpn ipc socket\n");
		return false;
	}

	return true;
}

void chipvpn_poll(chipvpn_t *vpn, uint64_t timeout) {
	struct timeval tv;
	tv.tv_sec  = (time_t)(timeout / 1000);
	tv.tv_usec = (suseconds_t)((timeout % 1000) * 1000);

	int max = 0;

	fd_set rdset, wdset;
	FD_ZERO(&rdset);
	FD_ZERO(&wdset);

	chipvpn_fdset(vpn, &rdset, &wdset, &max);
	
	if(select(max + 1, &rdset, &wdset, NULL, &tv) <= 0) {
		return;
	}

	chipvpn_isset(vpn, &rdset, &wdset);
}

void chipvpn_fdset(chipvpn_t *vpn, fd_set *rdset, fd_set *wdset, int *max) {
	int device_max = 0, socket_max = 0, ipc_max = 0;

	chipvpn_device_preselect(&vpn->device, rdset, wdset, &device_max);
	chipvpn_udp_preselect(&vpn->udp,       rdset, wdset, &socket_max);
	chipvpn_ipc_preselect(&vpn->ipc,       rdset, wdset, &ipc_max);

	*max = MAX(device_max, MAX(socket_max, ipc_max));
}

void chipvpn_isset(chipvpn_t *vpn, fd_set *rdset, fd_set *wdset) {
	chipvpn_device_postselect(&vpn->device, rdset, wdset);
	chipvpn_udp_postselect(&vpn->udp,       rdset, wdset);
	chipvpn_ipc_postselect(&vpn->ipc,       rdset, wdset);
}

/* ipc */
static void chipvpn_service_ipc(chipvpn_t *vpn) {
	while(chipvpn_queue_pop_acquire(&vpn->ipc.rx_queue) && chipvpn_queue_push_acquire(&vpn->ipc.tx_queue)) {
		uint8_t buffer[QUEUE_ENTRY_SIZE];

		size_t x = chipvpn_queue_pop(&vpn->ipc.rx_queue, buffer, sizeof(buffer) - 1, NULL);
		buffer[x] = '\0';

		chipvpn_config_command(vpn, (char*)buffer);

		chipvpn_queue_push(&vpn->ipc.tx_queue, "OK\n", 3, NULL);
	}
}

/* socket => tunnel */
static void chipvpn_service_udp(chipvpn_t *vpn) {
	/* a tun slot is reserved before each packet, chipvpn_receive_packet relies on it */
	while(chipvpn_queue_pop_acquire(&vpn->udp.rx_queue) && chipvpn_queue_push_acquire(&vpn->device.tx_queue)) {
		uint8_t buffer[QUEUE_ENTRY_SIZE];
		chipvpn_address_t address;

		size_t r = chipvpn_queue_pop(&vpn->udp.rx_queue, buffer, sizeof(buffer), &address);

		chipvpn_receive_packet(vpn, buffer, r, &address);
	}
}

/* tunnel => socket */
static void chipvpn_service_device(chipvpn_t *vpn) {
	while(chipvpn_queue_pop_acquire(&vpn->device.rx_queue) && chipvpn_queue_push_acquire(&vpn->udp.tx_queue)) {
		uint8_t buffer[QUEUE_ENTRY_SIZE];

		size_t r = chipvpn_queue_pop(&vpn->device.rx_queue, buffer, sizeof(buffer), NULL);
		if(r == 0) {
			continue;
		}

		/* cast packet into chipvpn_address_t based on ipv4 or ipv6 */
		chipvpn_address_t src = {0};
		chipvpn_address_t dst = {0};
		if(!chipvpn_packet_parse_ip(buffer, r, &src, &dst)) {
			continue;
		}

		/* lookup peer by the packet destination address (authentication) */
		chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_ip(&vpn->device, &dst);
		if(!peer || !SESSION_ACTIVE(&peer->session)) {
			continue;
		}

		/* if the packet source address is part of peer's outbound firewall (authorisation) */
		if(!chipvpn_firewall_match(&peer->firewall_outbound, &src)) {
			continue;
		}

		/* pad, encrypt and queue to the peer */
		chipvpn_send_data(peer, &vpn->device, &vpn->udp, buffer, r);
	}
}

void chipvpn_service(chipvpn_t *vpn) {
	/* update cached tick to the current time */
	chipvpn_update_tick();
	/* peer lifecycle service */
	chipvpn_device_service_peer(&vpn->device, &vpn->udp);
	/* chipvpn ipc service */
	chipvpn_service_ipc(vpn);
	/* chipvpn udp service */
	chipvpn_service_udp(vpn);
	/* chipvpn device service */
	chipvpn_service_device(vpn);
}

void chipvpn_cleanup(chipvpn_t *vpn) {
	chipvpn_device_cleanup(&vpn->device);
	chipvpn_udp_cleanup(&vpn->udp);
	chipvpn_ipc_cleanup(&vpn->ipc);
}