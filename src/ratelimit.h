#ifndef RATELIMIT_H
#define RATELIMIT_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include "address.h"

#define CHIPVPN_RATELIMIT_SIZE       16384U
#define CHIPVPN_RATELIMIT_MAX_TOKENS 3U
#define CHIPVPN_RATELIMIT_REFILL_MS  500U

typedef struct {
	chipvpn_address_t addr;
	uint64_t tokens;
	uint64_t last_update;
} chipvpn_ratelimit_entry_t;

typedef struct {
	chipvpn_ratelimit_entry_t *map;
} chipvpn_ratelimit_t;

bool       chipvpn_ratelimit_init(chipvpn_ratelimit_t *ratelimit);
uint32_t   chipvpn_ratelimit_hash_addr(const chipvpn_address_t *addr);
bool       chipvpn_ratelimit_match(chipvpn_ratelimit_t *ratelimit, const chipvpn_address_t *addr);
void       chipvpn_ratelimit_cleanup(chipvpn_ratelimit_t *ratelimit);

#ifdef __cplusplus
}
#endif

#endif