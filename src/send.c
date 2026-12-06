#include "send.h"
#include <endian.h>
#include "packet.h"
#include "noise.h"
#include "cookie.h"
#include "queue.h"
#include "chacha20poly1305.h"
#include "util.h"
#include "firewall.h"
#include "log.h"

bool chipvpn_send_auth(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue)) {
		return false;
	}

	chipvpn_packet_auth_t packet;
	if(chipvpn_noise_produce_connect(device, peer, &packet) != CHIPVPN_NOISE_OK) {
		return false;
	}

	/* mac1 & mac2 */
	chipvpn_cookie_add_macs(peer, &packet, sizeof(packet));

	/* update timers and clear pending passive keepalive */
	peer->last_transmission = chipvpn_get_tick();
	peer->last_initiation   = chipvpn_get_tick();
	PEER_ACK_CLEAR(peer, PEER_ACK_OWE_RX);

	LOG_INFO("%p says: keying to [%s]:%u\n", peer, chipvpn_address_to_char(address), address->port);

	return chipvpn_queue_push(&udp->tx_queue, &packet, sizeof(packet), address) > 0;
}

bool chipvpn_send_auth_reply(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue)) {
		return false;
	}

	chipvpn_packet_auth_reply_t packet;
	if(chipvpn_noise_produce_reply(device, peer, &packet) != CHIPVPN_NOISE_OK) {
		return false;
	}

	/* mac1 & mac2 */
	chipvpn_cookie_add_macs(peer, &packet, sizeof(packet));

	/* update timers and clear pending passive keepalive */
	peer->last_transmission = chipvpn_get_tick();
	PEER_ACK_CLEAR(peer, PEER_ACK_OWE_RX);

	LOG_INFO("%p says: replying auth to [%s]:%u\n", peer, chipvpn_address_to_char(address), address->port);

	return chipvpn_queue_push(&udp->tx_queue, &packet, sizeof(packet), address) > 0;
}

/* cookie reply to a handshake we are too overloaded to process */
bool chipvpn_send_cookie(chipvpn_device_t *device, chipvpn_udp_t *udp, uint32_t receiver_index, const uint8_t *mac1, chipvpn_address_t *address) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue)) {
		return false;
	}

	chipvpn_packet_cookie_t packet;
	if(chipvpn_cookie_produce(device, &packet, receiver_index, mac1, address) != CHIPVPN_COOKIE_OK) {
		return false;
	}

	return chipvpn_queue_push(&udp->tx_queue, &packet, sizeof(packet), address) > 0;
}

bool chipvpn_send_keepalive(chipvpn_peer_t *peer, chipvpn_udp_t *udp) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue) || !SESSION_ACTIVE(&peer->session)) {
		return false;
	}

	peer->session.counter++;

	chipvpn_packet_data_t header = {
		.type    = CHIPVPN_PACKET_DATA,
		.session = htole32(peer->session.outbound.id),
		.counter = htole64(peer->session.counter)
	};

	uint8_t empty[1] = {0};
	uint8_t mac[POLY1305_MAC_SIZE];

	bool success = chipvpn_crypto_chacha20_poly1305_encrypt(
		peer->session.outbound.key, 
		empty, 
		0, 
		peer->session.counter, 
		NULL, 
		0,
		mac
	);

	if(!success) {
		return false;
	}

	/* disarm PEER_ACK_OWE_RX because we sent a keepalive */
	PEER_ACK_CLEAR(peer, PEER_ACK_OWE_RX);

	/* any outbound packet is considered sending a keepalive packet */
	peer->last_transmission = chipvpn_get_tick();

	chipvpn_queue_vector_t vector[] = {
		{ .data = &header, .size = sizeof(header) }, 
		{ .data = mac, .size = sizeof(mac) }
	};

	return chipvpn_queue_push_vector(&udp->tx_queue, vector, 2, &peer->address) > 0;
}

bool chipvpn_send_data(chipvpn_t *vpn, uint8_t *buffer, size_t size) {
	/* cast packet into chipvpn_address_t based on ipv4 or ipv6 */
	chipvpn_address_t src = {0};
	chipvpn_address_t dst = {0};
	if(!chipvpn_packet_parse_ip(buffer, size, &src, &dst)) {
		return false;
	}

	/* lookup peer by the packet destination address (authentication) */
	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_ip(&vpn->device, &dst);
	if(!peer || !SESSION_ACTIVE(&peer->session)) {
		return false;
	}

	/* if the packet source address is part of peer's outbound firewall (authorisation) */
	if(!chipvpn_firewall_match(&peer->firewall_outbound, &src)) {
		return false;
	}

	/* pad packet to multiple of 16, capped at size of MTU */
	size_t padded = chipvpn_packet_pad_ip(buffer, size, vpn->device.mtu);
	if(padded == 0) {
		return false;
	}

	peer->session.counter++;

	chipvpn_packet_data_t header = {
		.type    = CHIPVPN_PACKET_DATA,
		.session = htole32(peer->session.outbound.id),
		.counter = htole64(peer->session.counter)
	};

	/* attempt to encrypt packet */
	uint8_t mac[POLY1305_MAC_SIZE];

	bool success = chipvpn_crypto_chacha20_poly1305_encrypt(
		peer->session.outbound.key, 
		buffer, 
		padded, 
		peer->session.counter, 
		NULL, 
		0,
		mac
	);

	if(!success) {
		return false;
	}

	/* remote peer owe us a keepalive or a packet */
	PEER_ACK_ARM(peer, PEER_ACK_OWE_TX);

	/* any outbound packet is considered sending a keepalive packet */
	peer->last_transmission = chipvpn_get_tick();

	peer->tx += size;

	chipvpn_queue_vector_t vector[] = {
		{ .data = &header, .size = sizeof(header) }, 
		{ .data = buffer, .size = padded },
		{ .data = mac, .size = sizeof(mac) }
	};

	chipvpn_queue_push_vector(&vpn->udp.tx_queue, vector, 3, &peer->address);

	return true;
}