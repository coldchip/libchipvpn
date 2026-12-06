#include "send.h"
#include <endian.h>
#include "packet.h"
#include "noise.h"
#include "cookie.h"
#include "queue.h"
#include "chacha20poly1305.h"
#include "util.h"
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

/* encrypt payload in place and queue it as a data packet, an empty payload is a keepalive */
static bool chipvpn_send_encrypted(chipvpn_peer_t *peer, chipvpn_udp_t *udp, uint8_t *payload, size_t size) {
	if(!chipvpn_queue_push_acquire(&udp->tx_queue) || !SESSION_ACTIVE(&peer->session)) {
		return false;
	}

	peer->session.counter++;

	chipvpn_packet_data_t header = {
		.type    = CHIPVPN_PACKET_DATA,
		.session = htole32(peer->session.outbound.id),
		.counter = htole64(peer->session.counter)
	};

	uint8_t mac[POLY1305_MAC_SIZE];

	bool success = chipvpn_crypto_chacha20_poly1305_encrypt(
		peer->session.outbound.key, 
		payload, 
		size, 
		peer->session.counter, 
		NULL, 
		0,
		mac
	);

	if(!success) {
		return false;
	}

	/* any outbound packet is considered sending a keepalive packet */
	peer->last_transmission = chipvpn_get_tick();

	chipvpn_queue_vector_t vector[] = {
		{ .data = &header, .size = sizeof(header) }, 
		{ .data = payload, .size = size },
		{ .data = mac, .size = sizeof(mac) }
	};

	return chipvpn_queue_push_vector(&udp->tx_queue, vector, 3, &peer->address) > 0;
}

bool chipvpn_send_keepalive(chipvpn_peer_t *peer, chipvpn_udp_t *udp) {
	uint8_t empty[1] = {0};

	if(!chipvpn_send_encrypted(peer, udp, empty, 0)) {
		return false;
	}

	/* disarm PEER_ACK_OWE_RX because we sent a keepalive */
	PEER_ACK_CLEAR(peer, PEER_ACK_OWE_RX);

	return true;
}

bool chipvpn_send_data(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, uint8_t *buffer, size_t size) {
	/* pad packet to multiple of 16, capped at size of MTU */
	size_t padded = chipvpn_packet_pad_ip(buffer, size, device->mtu);
	if(padded == 0) {
		return false;
	}

	if(!chipvpn_send_encrypted(peer, udp, buffer, padded)) {
		return false;
	}

	/* remote peer owe us a keepalive or a packet */
	PEER_ACK_ARM(peer, PEER_ACK_OWE_TX);

	peer->tx += size;

	return true;
}
