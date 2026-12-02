#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <stdint.h>
#include <stddef.h>
#include "chacha20poly1305.h"
#include "chacha20.h"
#include "poly1305.h"
#include "util.h"

static const uint8_t pad0[16] = {0};

static void chacha20_poly1305_mac(poly1305_context *poly1305_ctx, const uint8_t *block0, const uint8_t *data, size_t data_size, const uint8_t *aad, size_t aad_size, uint8_t *mac) {
	poly1305_init(poly1305_ctx, block0);

	if(aad_size > 0) {
		poly1305_update(poly1305_ctx, aad, aad_size);
		poly1305_update(poly1305_ctx, pad0, (0x10 - aad_size) & 0xf);
	}

	if(data_size > 0) {
		poly1305_update(poly1305_ctx, data, data_size);
		poly1305_update(poly1305_ctx, pad0, (0x10 - data_size) & 0xf);
	}

	uint64_t aad_size_64  = htole64((uint64_t)aad_size);
	uint64_t data_size_64 = htole64((uint64_t)data_size);

	poly1305_update(poly1305_ctx, (const unsigned char *)&aad_size_64, sizeof(aad_size_64));
	poly1305_update(poly1305_ctx, (const unsigned char *)&data_size_64, sizeof(data_size_64));

	poly1305_finish(poly1305_ctx, mac);
}

static bool chacha20_poly1305_encrypt_nonce(const uint8_t *key, const uint8_t *nonce, uint8_t *data, size_t data_size, const uint8_t *aad, size_t aad_size, uint8_t *mac) {
	chacha20_t chacha20_ctx;
	poly1305_context poly1305_ctx;
	uint8_t block0[64] = {0};

	chacha20_init(&chacha20_ctx, key, nonce);
	chacha20_xcrypt(&chacha20_ctx, block0, sizeof(block0));
	chacha20_xcrypt(&chacha20_ctx, data, data_size);

	chacha20_poly1305_mac(&poly1305_ctx, block0, data, data_size, aad, aad_size, mac);

	chipvpn_secure_zero(block0, sizeof(block0));
	chipvpn_secure_zero(&chacha20_ctx, sizeof(chacha20_ctx));
	chipvpn_secure_zero(&poly1305_ctx, sizeof(poly1305_ctx));

	return true;
}

static bool chacha20_poly1305_decrypt_nonce(const uint8_t *key, const uint8_t *nonce, uint8_t *data, size_t data_size, const uint8_t *aad, size_t aad_size, const uint8_t *mac) {
	chacha20_t chacha20_ctx;
	poly1305_context poly1305_ctx;
	uint8_t computed_mac[POLY1305_MAC_SIZE];
	uint8_t block0[64] = {0};

	chacha20_init(&chacha20_ctx, key, nonce);
	chacha20_xcrypt(&chacha20_ctx, block0, sizeof(block0));

	chacha20_poly1305_mac(&poly1305_ctx, block0, data, data_size, aad, aad_size, computed_mac);

	bool valid = chipvpn_secure_memcmp(computed_mac, mac, POLY1305_MAC_SIZE) == 0;
	if(valid) {
		chacha20_xcrypt(&chacha20_ctx, data, data_size);
	}

	chipvpn_secure_zero(computed_mac, sizeof(computed_mac));
	chipvpn_secure_zero(block0, sizeof(block0));
	chipvpn_secure_zero(&chacha20_ctx, sizeof(chacha20_ctx));
	chipvpn_secure_zero(&poly1305_ctx, sizeof(poly1305_ctx));

	return valid;
}

bool chipvpn_crypto_chacha20_poly1305_encrypt(const uint8_t *key, uint8_t *data, size_t data_size, uint64_t counter, const uint8_t *aad, size_t aad_size, uint8_t *mac) {
	uint8_t nonce[CHACHA20_NONCE_SIZE] = {0};
	for(int i = 0; i < 8; i++) {
		nonce[4 + i] = (uint8_t)(counter >> (8 * i));
	}

	return chacha20_poly1305_encrypt_nonce(key, nonce, data, data_size, aad, aad_size, mac);
}

bool chipvpn_crypto_chacha20_poly1305_decrypt(const uint8_t *key, uint8_t *data, size_t data_size, uint64_t counter, const uint8_t *aad, size_t aad_size, const uint8_t *mac) {
	uint8_t nonce[CHACHA20_NONCE_SIZE] = {0};
	for(int i = 0; i < 8; i++) {
		nonce[4 + i] = (uint8_t)(counter >> (8 * i));
	}

	return chacha20_poly1305_decrypt_nonce(key, nonce, data, data_size, aad, aad_size, mac);
}

bool chipvpn_crypto_xchacha20_poly1305_encrypt(const uint8_t *key, uint8_t *data, size_t data_size, const uint8_t *nonce, const uint8_t *aad, size_t aad_size, uint8_t *mac) {
	SECURE32 uint8_t subkey[CHACHA20_KEY_SIZE];
	uint8_t subnonce[CHACHA20_NONCE_SIZE] = {0};

	hchacha20(subkey, key, nonce);
	memcpy(subnonce + 4, nonce + 16, 8);

	return chacha20_poly1305_encrypt_nonce(subkey, subnonce, data, data_size, aad, aad_size, mac);
}

bool chipvpn_crypto_xchacha20_poly1305_decrypt(const uint8_t *key, uint8_t *data, size_t data_size, const uint8_t *nonce, const uint8_t *aad, size_t aad_size, const uint8_t *mac) {
	SECURE32 uint8_t subkey[CHACHA20_KEY_SIZE];
	uint8_t subnonce[CHACHA20_NONCE_SIZE] = {0};

	hchacha20(subkey, key, nonce);
	memcpy(subnonce + 4, nonce + 16, 8);

	return chacha20_poly1305_decrypt_nonce(subkey, subnonce, data, data_size, aad, aad_size, mac);
}