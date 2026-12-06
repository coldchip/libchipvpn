#ifndef SEND_H
#define SEND_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "address.h"
#include "udp.h"
#include "types.h"

/* only .c files include this header, so it can never be part of an include cycle */

bool           chipvpn_send_initiation(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address);
bool           chipvpn_send_response(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address);
bool           chipvpn_send_cookie(chipvpn_device_t *device, chipvpn_udp_t *udp, uint32_t receiver_index, const uint8_t *mac1, chipvpn_address_t *address);
bool           chipvpn_send_keepalive(chipvpn_peer_t *peer, chipvpn_udp_t *udp);
bool           chipvpn_send_data(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, uint8_t *buffer, size_t size);

#ifdef __cplusplus
}
#endif

#endif
