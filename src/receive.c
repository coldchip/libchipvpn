#include <endian.h>
#include "receive.h"
#include "send.h"
#include "peer.h"
#include "device.h"
#include "packet.h"
#include "noise.h"
#include "cookie.h"
#include "bitmap.h"
#include "firewall.h"
#include "ipc.h"
#include "queue.h"
#include "log.h"
#include "util.h"
#include "chacha20poly1305.h"

/* validate mac1/mac2 + ratelimit, sending a cookie reply if overloaded */
static bool chipvpn_validate_handshake(chipvpn_t *vpn, const void *packet, size_t size, uint32_t sender_index, const uint8_t *mac1, chipvpn_address_t *address) {
	int status = chipvpn_cookie_validate_packet(&vpn->device, packet, size, address);
	if(status == CHIPVPN_COOKIE_OK) {
		return true;
	}

	if(status == CHIPVPN_COOKIE_REQUIRED) {
		chipvpn_send_cookie(&vpn->device, &vpn->udp, sender_index, mac1, address);
	}

	return false;
}

/* handshake initiation from a peer */
static void chipvpn_handle_auth(chipvpn_t *vpn, uint8_t *buffer, size_t size, chipvpn_address_t *address) {
	if(size != sizeof(chipvpn_packet_auth_t)) {
		return;
	}

	chipvpn_packet_auth_t *packet = (chipvpn_packet_auth_t*)buffer;

	/* mac1, and mac2 + ratelimit when overloaded */
	if(!chipvpn_validate_handshake(vpn, packet, size, le32toh(packet->sender_index), packet->mac1, address)) {
		return;
	}

	chipvpn_peer_t *peer = NULL;
	uint8_t static_public[CURVE25519_KEY_SIZE];

	/* process auth packet */
	int status = chipvpn_noise_consume_connect(&vpn->device, &peer, packet, static_public);
	if(status != CHIPVPN_NOISE_OK) {
		/* unknown peer, let the controller decide */
		if(status == CHIPVPN_NOISE_ERR_LOOKUP) {
			chipvpn_ipc_send_auth(&vpn->ipc, static_public, address, packet);
		}
		return;
	}

	chipvpn_peer_recv_connect(peer, &vpn->device, &vpn->udp, address);
}

/* handshake response to an initiation we just sent */
static void chipvpn_handle_auth_reply(chipvpn_t *vpn, uint8_t *buffer, size_t size, chipvpn_address_t *address) {
	if(size != sizeof(chipvpn_packet_auth_reply_t)) {
		return;
	}

	chipvpn_packet_auth_reply_t *packet = (chipvpn_packet_auth_reply_t*)buffer;

	/* mac1, and mac2 + ratelimit when overloaded */
	if(!chipvpn_validate_handshake(vpn, packet, size, le32toh(packet->sender_index), packet->mac1, address)) {
		return;
	}

	chipvpn_peer_t *peer = NULL;

	/* process auth reply packet */
	if(chipvpn_noise_consume_reply(&vpn->device, &peer, packet) != CHIPVPN_NOISE_OK) {
		return;
	}

	chipvpn_peer_recv_auth_reply(peer, &vpn->udp, address);
}

/* cookie reply from an overloaded peer */
static void chipvpn_handle_cookie(chipvpn_t *vpn, uint8_t *buffer, size_t size) {
	if(size != sizeof(chipvpn_packet_cookie_t)) {
		return;
	}

	chipvpn_packet_cookie_t *packet = (chipvpn_packet_cookie_t*)buffer;

	chipvpn_peer_t *peer = NULL;

	/* process cookie packet */
	if(chipvpn_cookie_consume(&vpn->device, &peer, packet) != CHIPVPN_COOKIE_OK) {
		return;
	}

	LOG_INFO("%p says: peer is overloaded, received cookie\n", peer);
}

/* encrypted data or keepalive from a peer */
static void chipvpn_handle_data(chipvpn_t *vpn, uint8_t *buffer, size_t size, chipvpn_address_t *address) {
	if(size < sizeof(chipvpn_packet_data_t) + CHACHA20_POLY1305_ENC_LEN(0)) {
		return;
	}

	chipvpn_packet_data_t *header       = (chipvpn_packet_data_t*)buffer;
	uint32_t               session_id   = le32toh(header->session);
	uint64_t               counter      = le64toh(header->counter);
	uint8_t               *payload      = header->payload;
	size_t                 payload_size = CHACHA20_POLY1305_DEC_LEN(size - sizeof(*header));
	uint8_t               *mac          = buffer + CHACHA20_POLY1305_DEC_LEN(size);

	chipvpn_noise_session_t *session = NULL;

	/* lookup peer by its index */
	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_session(&vpn->device, &session, session_id);
	if(!peer || !session) {
		return;
	}

	/* attempt to decrypt packet */
	bool success = chipvpn_crypto_chacha20_poly1305_decrypt(
		session->inbound.key, 
		payload, 
		payload_size, 
		counter, 
		NULL, 
		0, 
		mac
	);

	if(!success) {
		return;
	}

	/* must be after decrypt */
	if(!chipvpn_bitmap_validate(&session->bitmap, counter)) {
		return;
	}

	/* update address if it doesn't match */
	if(!chipvpn_address_endpoint_match(&peer->address, address)) {
		peer->address = *address;
	}

	/* promote session if remote peer uses new session, session must not be used after this */
	if(session == &peer->next_session) {
		chipvpn_peer_session_promote(peer);
	}

	/* keepalive packet, update timers */
	if(payload_size == 0) {
		chipvpn_peer_recv_keepalive(peer);
		return;
	}

	/* we owe remote a keepalive packet */
	PEER_ACK_ARM(peer, PEER_ACK_OWE_RX);

	/* unpad plaintext to ip total length */
	size_t unpadded = chipvpn_packet_unpad_ip(payload, payload_size);
	if(unpadded == 0) {
		return;
	}

	/* cast packet into chipvpn_address_t based on ipv4 or ipv6 */
	chipvpn_address_t src = {0};
	chipvpn_address_t dst = {0};
	if(!chipvpn_packet_parse_ip(payload, unpadded, &src, &dst)) {
		return;
	}

	/* if the packet source address is part of peer's allowedip (authentication) */
	if(!chipvpn_peer_allowip_match(peer, &src)) {
		return;
	}

	/* if the packet destination address is part of peer's inbound firewall (authorisation) */
	if(!chipvpn_firewall_match(&peer->firewall_inbound, &dst)) {
		return;
	}

	peer->rx += unpadded;

	chipvpn_queue_push(&vpn->device.tx_queue, payload, unpadded, NULL);
}

/* 
 * one packet from the socket, dispatched by type. decrypted data is pushed to the
 * tun tx queue without checking for room, so the caller must have a free slot there 
*/
void chipvpn_receive_packet(chipvpn_t *vpn, uint8_t *buffer, size_t size, chipvpn_address_t *address) {
	if(size < sizeof(uint8_t)) {
		return;
	}

	switch(buffer[0]) {
		case CHIPVPN_PACKET_AUTH:       chipvpn_handle_auth(vpn, buffer, size, address);       break;
		case CHIPVPN_PACKET_AUTH_REPLY: chipvpn_handle_auth_reply(vpn, buffer, size, address); break;
		case CHIPVPN_PACKET_COOKIE:     chipvpn_handle_cookie(vpn, buffer, size);              break;
		case CHIPVPN_PACKET_DATA:       chipvpn_handle_data(vpn, buffer, size, address);       break;
	}
}
