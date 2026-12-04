#include <string.h>
#include <endian.h>
#include "noise.h"
#include "packet.h"
#include "ratelimit.h"
#include "util.h"
#include "blake2s.h"
#include "chacha20poly1305.h"
#include "peer.h"

void chipvpn_noise_concat(uint8_t *hash, const uint8_t *src, size_t size) {
	blake2s_ctx ctx;
	blake2s_init(&ctx, BLAKE2S_HASH_SIZE, NULL, 0);
	blake2s_update(&ctx, hash, BLAKE2S_HASH_SIZE);
	blake2s_update(&ctx, src, size);
	blake2s_final(&ctx, hash);
}

void chipvpn_noise_init(uint8_t *chain_key, uint8_t *hash_key, const uint8_t *peer_pub) {
	static const char protocol[]   = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
	static const char identifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";

	blake2s(chain_key, BLAKE2S_HASH_SIZE, NULL, 0, protocol, sizeof(protocol) - 1);
	memcpy(hash_key, chain_key, BLAKE2S_HASH_SIZE);

	chipvpn_noise_concat(hash_key, (const uint8_t*)identifier, sizeof(identifier) - 1);
	chipvpn_noise_concat(hash_key, peer_pub, CURVE25519_KEY_SIZE);
}

bool chipvpn_noise_generate_keypair(uint8_t *public_key, uint8_t *private_key) {
	static const uint8_t basepoint[CURVE25519_KEY_SIZE] = {9};

	if(!chipvpn_secure_random(private_key, CURVE25519_KEY_SIZE)) {
		return false;
	}

	private_key[0] &= 248;
	private_key[31] = (private_key[31] & 127) | 64;

	return curve25519(public_key, private_key, basepoint);
}

bool chipvpn_noise_compute_cookie(chipvpn_device_t *device, uint8_t *cookie, chipvpn_address_t *address) {
	blake2s_ctx ctx;

	/* rotate secret every CHIPVPN_COOKIE_MAX_AGE, so old cookies stop working */
	if(GTEQ(chipvpn_get_tick(), device->cookie.last_created + CHIPVPN_COOKIE_MAX_AGE)) {
		if(!chipvpn_secure_random(device->cookie.secret, sizeof(device->cookie.secret))) {
			return false;
		}
		device->cookie.last_created = chipvpn_get_tick();
	}

	uint16_t port = htobe16(address->port);

	/* cookie is bound to the source ip and port */
	blake2s_init(&ctx, CHIPVPN_COOKIE_SIZE, device->cookie.secret, sizeof(device->cookie.secret));
	if(address->type == CHIPVPN_ADDRESS_IPV4) {
		blake2s_update(&ctx, &address->ipv4, sizeof(address->ipv4));
	} else {
		blake2s_update(&ctx, address->ipv6, sizeof(address->ipv6));
	}
	blake2s_update(&ctx, &port, sizeof(port));
	blake2s_final(&ctx, cookie);

	return true;
}

void chipvpn_noise_label_key(uint8_t *key, const char *label, const uint8_t *peer_pub) {
	blake2s_ctx ctx;

	blake2s_init(&ctx, BLAKE2S_HASH_SIZE, NULL, 0);
	blake2s_update(&ctx, label, strlen(label));
	blake2s_update(&ctx, peer_pub, CURVE25519_KEY_SIZE);
	blake2s_final(&ctx, key);
}

void chipvpn_noise_compute_mac1(const void *packet, size_t size, uint8_t *mac1, const uint8_t *peer_pub) {
	uint8_t mac1_key[BLAKE2S_HASH_SIZE];

	chipvpn_noise_label_key(mac1_key, "mac1----", peer_pub);

	blake2s(mac1, POLY1305_MAC_SIZE, mac1_key, sizeof(mac1_key), packet, size);
}

void chipvpn_noise_compute_mac2(const void *packet, size_t size, uint8_t *mac2, const uint8_t *cookie) {
	if(!cookie) {
		chipvpn_secure_zero(mac2, POLY1305_MAC_SIZE);
		return;
	}

	blake2s(mac2, POLY1305_MAC_SIZE, cookie, CHIPVPN_COOKIE_SIZE, packet, size);
}

int chipvpn_noise_verify_macs(chipvpn_device_t *device, const void *packet, size_t mac1_offset, const uint8_t *mac1, const uint8_t *mac2, chipvpn_address_t *address, bool overloaded) {
	uint8_t computed_mac1[POLY1305_MAC_SIZE];
	chipvpn_noise_compute_mac1(packet, mac1_offset, computed_mac1, device->static_public);
	if(chipvpn_secure_memcmp(mac1, computed_mac1, sizeof(computed_mac1)) != 0) {
		return CHIPVPN_NOISE_ERR_MAC;
	}

	if(!overloaded) {
		return CHIPVPN_NOISE_OK;
	}

	uint8_t cookie[CHIPVPN_COOKIE_SIZE];
	uint8_t computed_mac2[POLY1305_MAC_SIZE];
	if(!chipvpn_noise_compute_cookie(device, cookie, address)) {
		return CHIPVPN_NOISE_ERR_RNG;
	}

	chipvpn_noise_compute_mac2(packet, mac1_offset + POLY1305_MAC_SIZE, computed_mac2, cookie);
	chipvpn_secure_zero(cookie, sizeof(cookie));

	if(chipvpn_secure_memcmp(mac2, computed_mac2, sizeof(computed_mac2)) != 0) {
		return CHIPVPN_NOISE_ERR_COOKIE;
	}

	/* 
	 * the valid cookie proves the source can receive at its address, so a
	 * per-source limit can't be drained by spoofed packets 
	*/
	if(!chipvpn_ratelimit_match(&device->ratelimit, address)) {
		return CHIPVPN_NOISE_ERR_RATELIMIT;
	}

	return CHIPVPN_NOISE_OK;
}

bool chipvpn_noise_encrypt_and_mix(uint8_t *hash_key, const uint8_t *cipher_key, uint8_t *data, size_t size, uint8_t *mac) {
	blake2s_ctx ctx;

	if(!chipvpn_crypto_chacha20_poly1305_encrypt(cipher_key, data, size, 0, hash_key, BLAKE2S_HASH_SIZE, mac)) {
		return false;
	}

	blake2s_init(&ctx, BLAKE2S_HASH_SIZE, NULL, 0);
	blake2s_update(&ctx, hash_key, BLAKE2S_HASH_SIZE);
	if(size > 0) {
		blake2s_update(&ctx, data, size);
	}
	blake2s_update(&ctx, mac, POLY1305_MAC_SIZE);
	blake2s_final(&ctx, hash_key);

	return true;
}

bool chipvpn_noise_decrypt_and_mix(uint8_t *hash_key, const uint8_t *cipher_key, uint8_t *data, size_t size, const uint8_t *mac) {
	blake2s_ctx ctx;

	blake2s_init(&ctx, BLAKE2S_HASH_SIZE, NULL, 0);
	blake2s_update(&ctx, hash_key, BLAKE2S_HASH_SIZE);
	if(size > 0) {
		blake2s_update(&ctx, data, size);
	}
	blake2s_update(&ctx, mac, POLY1305_MAC_SIZE);

	if(!chipvpn_crypto_chacha20_poly1305_decrypt(cipher_key, data, size, 0, hash_key, BLAKE2S_HASH_SIZE, mac)) {
		return false;
	}

	blake2s_final(&ctx, hash_key);

	return true;
}

void chipvpn_noise_kdf(uint8_t *t1, uint8_t *t2, uint8_t *t3, const uint8_t *chain_key, const uint8_t *data, size_t size) {
	SECURE32 uint8_t tau0[BLAKE2S_HASH_SIZE];
	uint8_t output[BLAKE2S_HASH_SIZE + 1];

	blake2s_hmac(tau0, chain_key, BLAKE2S_HASH_SIZE, data, size);

	output[0] = 1;
	blake2s_hmac(output, tau0, BLAKE2S_HASH_SIZE, output, 1);
	memcpy(t1, output, BLAKE2S_HASH_SIZE);

	if(t2) {
		output[BLAKE2S_HASH_SIZE] = 2;
		blake2s_hmac(output, tau0, BLAKE2S_HASH_SIZE, output, BLAKE2S_HASH_SIZE + 1);
		memcpy(t2, output, BLAKE2S_HASH_SIZE);
	}

	if(t3) {
		output[BLAKE2S_HASH_SIZE] = 3;
		blake2s_hmac(output, tau0, BLAKE2S_HASH_SIZE, output, BLAKE2S_HASH_SIZE + 1);
		memcpy(t3, output, BLAKE2S_HASH_SIZE);
	}

	chipvpn_secure_zero(tau0, sizeof(tau0));
	chipvpn_secure_zero(output, sizeof(output));
}

int chipvpn_noise_produce_connect(chipvpn_device_t *device, chipvpn_peer_t *peer, chipvpn_packet_auth_t *packet) {
	SECURE32 uint8_t chain_key[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t hash_key[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t ephemeral_public[CURVE25519_KEY_SIZE];
	SECURE32 uint8_t ephemeral_private[CURVE25519_KEY_SIZE];
	SECURE32 uint8_t dh[CURVE25519_KEY_SIZE];
	SECURE32 uint8_t key[CHACHA20_KEY_SIZE];

	uint32_t inbound_id = chipvpn_device_generate_index(device);
	if(inbound_id == 0) {
		return CHIPVPN_NOISE_ERR_INDEX;
	}

	chipvpn_secure_zero(packet, sizeof(*packet));
	packet->type         = CHIPVPN_PACKET_AUTH;
	packet->sender_index = htole32(inbound_id);

	chipvpn_noise_init(chain_key, hash_key, peer->config.static_public);

	/* e */
	if(!chipvpn_noise_generate_keypair(ephemeral_public, ephemeral_private)) {
		return CHIPVPN_NOISE_ERR_RNG;
	}
	memcpy(packet->ephemeral_public, ephemeral_public, sizeof(ephemeral_public));
	chipvpn_noise_kdf1(chain_key, chain_key, ephemeral_public, sizeof(ephemeral_public));
	chipvpn_noise_concat(hash_key, ephemeral_public, sizeof(ephemeral_public));

	/* es */
	if(!curve25519(dh, ephemeral_private, peer->config.static_public)) {
		return CHIPVPN_NOISE_ERR_DH;
	}
	chipvpn_noise_kdf2(chain_key, key, chain_key, dh, sizeof(dh));

	/* s */
	memcpy(packet->static_public, device->static_public, sizeof(packet->static_public));
	if(!chipvpn_noise_encrypt_and_mix(hash_key, key, packet->static_public, sizeof(packet->static_public), packet->static_public_mac)) {
		return CHIPVPN_NOISE_ERR_AEAD;
	}

	/* ss */
	if(!curve25519(dh, device->static_private, peer->config.static_public)) {
		return CHIPVPN_NOISE_ERR_DH;
	}
	chipvpn_noise_kdf2(chain_key, key, chain_key, dh, sizeof(dh));

	/* timestamp */
	chipvpn_tai64n(packet->timestamp);
	if(!chipvpn_noise_encrypt_and_mix(hash_key, key, packet->timestamp, sizeof(packet->timestamp), packet->timestamp_mac)) {
		return CHIPVPN_NOISE_ERR_AEAD;
	}

	/* get the cookie (if exists) */
	uint8_t *cookie = COOKIE_FRESH(&peer->cookie) ? peer->cookie.value : NULL;

	/* mac1 & mac2, mac2 only if we hold a fresh cookie from the peer */
	chipvpn_noise_compute_mac1(packet, offsetof(chipvpn_packet_auth_t, mac1), packet->mac1, peer->config.static_public);
	chipvpn_noise_compute_mac2(packet, offsetof(chipvpn_packet_auth_t, mac2), packet->mac2, cookie);

	/* commit states */
	chipvpn_secure_zero(&peer->handshake, sizeof(peer->handshake));
	memcpy(peer->handshake.chain_key,         chain_key,         sizeof(chain_key));
	memcpy(peer->handshake.hash_key,          hash_key,          sizeof(hash_key));
	memcpy(peer->handshake.ephemeral_private, ephemeral_private, sizeof(ephemeral_private));
	memcpy(peer->cookie.mac1,                 packet->mac1,      sizeof(packet->mac1));

	peer->cookie.has_mac1      = true;
	peer->handshake.inbound_id = inbound_id;

	return CHIPVPN_NOISE_OK;
}

int chipvpn_noise_consume_connect(chipvpn_device_t *device, chipvpn_peer_t **peer_out, chipvpn_packet_auth_t *packet, chipvpn_address_t *address, bool overloaded, uint8_t *static_public_out) {
	SECURE32 uint8_t chain_key[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t hash_key[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t static_public[CURVE25519_KEY_SIZE];
	SECURE32 uint8_t ephemeral_public[CURVE25519_KEY_SIZE];
	SECURE32 uint8_t ephemeral_private[CURVE25519_KEY_SIZE];
	SECURE32 uint8_t dh[CURVE25519_KEY_SIZE];
	SECURE32 uint8_t key[CHACHA20_KEY_SIZE];
	uint8_t timestamp[TAI64N_SIZE];

	/* mac1 & mac2, mac2 is only demanded when overloaded */
	int status = chipvpn_noise_verify_macs(device, packet, offsetof(chipvpn_packet_auth_t, mac1), packet->mac1, packet->mac2, address, overloaded);
	if(status != CHIPVPN_NOISE_OK) {
		return status;
	}

	chipvpn_noise_init(chain_key, hash_key, device->static_public);

	/* e */
	chipvpn_noise_kdf1(chain_key, chain_key, packet->ephemeral_public, sizeof(packet->ephemeral_public));
	chipvpn_noise_concat(hash_key, packet->ephemeral_public, sizeof(packet->ephemeral_public));

	/* es */
	if(!curve25519(dh, device->static_private, packet->ephemeral_public)) {
		return CHIPVPN_NOISE_ERR_DH;
	}
	chipvpn_noise_kdf2(chain_key, key, chain_key, dh, sizeof(dh));

	/* s */
	memcpy(static_public, packet->static_public, sizeof(static_public));
	if(!chipvpn_noise_decrypt_and_mix(hash_key, key, static_public, sizeof(static_public), packet->static_public_mac)) {
		return CHIPVPN_NOISE_ERR_AEAD;
	}

	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_pubkey(device, static_public);
	if(!peer) {
		if(static_public_out) {
			memcpy(static_public_out, static_public, sizeof(static_public));
		}
		return CHIPVPN_NOISE_ERR_LOOKUP;
	}

	/* ss */
	if(!curve25519(dh, device->static_private, peer->config.static_public)) {
		return CHIPVPN_NOISE_ERR_DH;
	}
	chipvpn_noise_kdf2(chain_key, key, chain_key, dh, sizeof(dh));

	/* timestamp & replay check */
	memcpy(timestamp, packet->timestamp, sizeof(timestamp));
	if(!chipvpn_noise_decrypt_and_mix(hash_key, key, timestamp, sizeof(timestamp), packet->timestamp_mac)) {
		return CHIPVPN_NOISE_ERR_AEAD;
	}
	if(memcmp(timestamp, peer->timestamp, sizeof(peer->timestamp)) <= 0) {
		return CHIPVPN_NOISE_ERR_TIMESTAMP;
	}

	/* responder e */
	if(!chipvpn_noise_generate_keypair(ephemeral_public, ephemeral_private)) {
		return CHIPVPN_NOISE_ERR_RNG;
	}
	chipvpn_noise_kdf1(chain_key, chain_key, ephemeral_public, sizeof(ephemeral_public));
	chipvpn_noise_concat(hash_key, ephemeral_public, sizeof(ephemeral_public));

	/* ee */
	if(!curve25519(dh, ephemeral_private, packet->ephemeral_public)) {
		return CHIPVPN_NOISE_ERR_DH;
	}
	chipvpn_noise_kdf1(chain_key, chain_key, dh, sizeof(dh));

	/* se */
	if(!curve25519(dh, ephemeral_private, peer->config.static_public)) {
		return CHIPVPN_NOISE_ERR_DH;
	}
	chipvpn_noise_kdf1(chain_key, chain_key, dh, sizeof(dh));

	/* commit states */
	chipvpn_secure_zero(&peer->handshake, sizeof(peer->handshake));
	memcpy(peer->timestamp,                  timestamp,        sizeof(timestamp));
	memcpy(peer->handshake.chain_key,        chain_key,        sizeof(chain_key));
	memcpy(peer->handshake.hash_key,         hash_key,         sizeof(hash_key));
	memcpy(peer->handshake.ephemeral_public, ephemeral_public, sizeof(ephemeral_public));

	peer->cookie.has_mac1       = false;
	peer->handshake.outbound_id = le32toh(packet->sender_index);

	if(peer_out) {
		*peer_out = peer;
	}

	return CHIPVPN_NOISE_OK;
}

int chipvpn_noise_produce_reply(chipvpn_device_t *device, chipvpn_peer_t *peer, chipvpn_packet_auth_reply_t *packet) {
	SECURE32 uint8_t chain_key[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t hash_key[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t tau[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t key[CHACHA20_KEY_SIZE];
	uint8_t empty[1] = {0};

	memcpy(chain_key, peer->handshake.chain_key, sizeof(chain_key));
	memcpy(hash_key,  peer->handshake.hash_key,  sizeof(hash_key));

	uint32_t inbound_id = chipvpn_device_generate_index(device);
	if(inbound_id == 0) {
		return CHIPVPN_NOISE_ERR_INDEX;
	}

	chipvpn_secure_zero(packet, sizeof(*packet));
	packet->type           = CHIPVPN_PACKET_AUTH_REPLY;
	packet->sender_index   = htole32(inbound_id);
	packet->receiver_index = htole32(peer->handshake.outbound_id);
	memcpy(packet->ephemeral_public, peer->handshake.ephemeral_public, sizeof(packet->ephemeral_public));

	/* psk & empty payload */
	chipvpn_noise_kdf3(chain_key, tau, key, chain_key, peer->config.psk, sizeof(peer->config.psk));
	chipvpn_noise_concat(hash_key, tau, sizeof(tau));

	if(!chipvpn_noise_encrypt_and_mix(hash_key, key, empty, 0, packet->empty_mac)) {
		return CHIPVPN_NOISE_ERR_AEAD;
	}

	/* get the cookie (if exists) */
	uint8_t *cookie = COOKIE_FRESH(&peer->cookie) ? peer->cookie.value : NULL;

	/* mac1 & mac2, mac2 only if we hold a fresh cookie from the peer */
	chipvpn_noise_compute_mac1(packet, offsetof(chipvpn_packet_auth_reply_t, mac1), packet->mac1, peer->config.static_public);
	chipvpn_noise_compute_mac2(packet, offsetof(chipvpn_packet_auth_reply_t, mac2), packet->mac2, cookie);

	/* commit states */
	memcpy(peer->handshake.chain_key, chain_key,    sizeof(chain_key));
	memcpy(peer->cookie.mac1,         packet->mac1, sizeof(packet->mac1));

	peer->cookie.has_mac1      = true;
	peer->handshake.inbound_id = inbound_id;

	return CHIPVPN_NOISE_OK;
}

int chipvpn_noise_consume_reply(chipvpn_device_t *device, chipvpn_peer_t **peer_out, chipvpn_packet_auth_reply_t *packet, chipvpn_address_t *address, bool overloaded) {
	SECURE32 uint8_t chain_key[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t hash_key[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t dh[CURVE25519_KEY_SIZE];
	SECURE32 uint8_t tau[BLAKE2S_HASH_SIZE];
	SECURE32 uint8_t key[CHACHA20_KEY_SIZE];
	uint8_t empty[1] = {0};

	/* mac1 & mac2, mac2 is only demanded when overloaded */
	int status = chipvpn_noise_verify_macs(device, packet, offsetof(chipvpn_packet_auth_reply_t, mac1), packet->mac1, packet->mac2, address, overloaded);
	if(status != CHIPVPN_NOISE_OK) {
		return status;
	}

	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_handshake(device, le32toh(packet->receiver_index));
	if(!peer) {
		return CHIPVPN_NOISE_ERR_LOOKUP;
	}

	memcpy(chain_key, peer->handshake.chain_key, sizeof(chain_key));
	memcpy(hash_key,  peer->handshake.hash_key,  sizeof(hash_key));

	/* e */
	chipvpn_noise_kdf1(chain_key, chain_key, packet->ephemeral_public, sizeof(packet->ephemeral_public));
	chipvpn_noise_concat(hash_key, packet->ephemeral_public, sizeof(packet->ephemeral_public));

	/* ee */
	if(!curve25519(dh, peer->handshake.ephemeral_private, packet->ephemeral_public)) {
		return CHIPVPN_NOISE_ERR_DH;
	}
	chipvpn_noise_kdf1(chain_key, chain_key, dh, sizeof(dh));

	/* se */
	if(!curve25519(dh, device->static_private, packet->ephemeral_public)) {
		return CHIPVPN_NOISE_ERR_DH;
	}
	chipvpn_noise_kdf1(chain_key, chain_key, dh, sizeof(dh));

	/* psk & empty payload */
	chipvpn_noise_kdf3(chain_key, tau, key, chain_key, peer->config.psk, sizeof(peer->config.psk));
	chipvpn_noise_concat(hash_key, tau, sizeof(tau));

	if(!chipvpn_noise_decrypt_and_mix(hash_key, key, empty, 0, packet->empty_mac)) {
		return CHIPVPN_NOISE_ERR_AEAD;
	}

	/* commit states */
	memcpy(peer->handshake.chain_key, chain_key, sizeof(chain_key));

	peer->cookie.has_mac1       = false;
	peer->handshake.outbound_id = le32toh(packet->sender_index);

	if(peer_out) {
		*peer_out = peer;
	}

	return CHIPVPN_NOISE_OK;
}

int chipvpn_noise_produce_cookie(chipvpn_device_t *device, chipvpn_packet_cookie_t *packet, uint32_t receiver_index, const uint8_t *mac1, chipvpn_address_t *address) {
	SECURE32 uint8_t key[CHACHA20_KEY_SIZE];

	chipvpn_secure_zero(packet, sizeof(*packet));
	packet->type           = CHIPVPN_PACKET_COOKIE;
	packet->receiver_index = htole32(receiver_index);

	if(!chipvpn_secure_random(packet->nonce, sizeof(packet->nonce))) {
		return CHIPVPN_NOISE_ERR_RNG;
	}

	/* cookie */
	if(!chipvpn_noise_compute_cookie(device, packet->cookie, address)) {
		return CHIPVPN_NOISE_ERR_RNG;
	}

	/* encrypt cookie, bound to the mac1 of the handshake packet it answers */
	chipvpn_noise_label_key(key, "cookie--", device->static_public);
	if(!chipvpn_crypto_xchacha20_poly1305_encrypt(key, packet->cookie, sizeof(packet->cookie), packet->nonce, mac1, POLY1305_MAC_SIZE, packet->mac)) {
		return CHIPVPN_NOISE_ERR_AEAD;
	}

	return CHIPVPN_NOISE_OK;
}

int chipvpn_noise_consume_cookie(chipvpn_device_t *device, chipvpn_peer_t **peer_out, chipvpn_packet_cookie_t *packet) {
	SECURE32 uint8_t key[CHACHA20_KEY_SIZE];
	uint8_t cookie[CHIPVPN_COOKIE_SIZE];

	/* cookie answers either our pending connect, or the reply that started our next session */
	uint32_t receiver_index = le32toh(packet->receiver_index);

	chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_handshake(device, receiver_index);
	if(!peer)       peer = chipvpn_device_lookup_peer_by_session(device, NULL, receiver_index);

	if(!peer) {
		return CHIPVPN_NOISE_ERR_LOOKUP;
	}

	/* check if peer has mac1 set */
	if(!peer->cookie.has_mac1) {
		return CHIPVPN_NOISE_ERR_MAC;
	}

	/* decrypt cookie against the mac1 we last sent */
	chipvpn_noise_label_key(key, "cookie--", peer->config.static_public);
	memcpy(cookie, packet->cookie, sizeof(cookie));
	if(!chipvpn_crypto_xchacha20_poly1305_decrypt(key, cookie, sizeof(cookie), packet->nonce, peer->cookie.mac1, sizeof(peer->cookie.mac1), packet->mac)) {
		return CHIPVPN_NOISE_ERR_AEAD;
	}

	/* commit state */
	memcpy(peer->cookie.value, cookie, sizeof(cookie));

	peer->cookie.has_mac1     = false;
	peer->cookie.last_created = chipvpn_get_tick();

	if(peer_out) {
		*peer_out = peer;
	}

	return CHIPVPN_NOISE_OK;
}

void chipvpn_noise_begin_session(chipvpn_peer_t *peer, bool is_initiator) {
	chipvpn_peer_session_t *next = &peer->next_session;
	uint8_t *tx_key = is_initiator ? next->outbound.key : next->inbound.key;
	uint8_t *rx_key = is_initiator ? next->inbound.key  : next->outbound.key;
	uint8_t empty[1] = {0};

	chipvpn_noise_kdf2(tx_key, rx_key, peer->handshake.chain_key, empty, 0);

	next->last_created = chipvpn_get_tick();
	next->counter      = 0ULL;
	next->inbound.id   = peer->handshake.inbound_id;
	next->outbound.id  = peer->handshake.outbound_id;
	chipvpn_bitmap_reset(&next->bitmap);

	chipvpn_secure_zero(&peer->handshake, sizeof(peer->handshake));
}