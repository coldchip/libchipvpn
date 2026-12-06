#ifndef RECEIVE_H
#define RECEIVE_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stddef.h>
#include "address.h"
#include "chipvpn.h"

/* only .c files include this header, so it can never be part of an include cycle */

void           chipvpn_receive_packet(chipvpn_t *vpn, uint8_t *buffer, size_t size, chipvpn_address_t *address);

#ifdef __cplusplus
}
#endif

#endif
