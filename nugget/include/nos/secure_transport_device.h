#include <nos/device.h>
#include <stddef.h>

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/**
 * The Secure Transport Device interface is an extension of the regular NOS
 * device interface present in nos/device.h, where the implementation must
 * implement the following additional functions in addition to
 * `nos_device_open`
 */

/**
 *
 * Turns on secure_transport for further calls to nos_application_call() using
 * the provided `nos_device` handle.
 *
 * @param[in]  device nos_device handle
 * @param[out] psk    pre-shared key
 *
 * @return 0 if able to successfully enable secure transport for the given
 * handle
 */
int nos_device_enable_secure_transport(struct nos_device* device,
                                       const uint8_t* psk, size_t psk_size);

/**
 * Turns off secure_transport for further calls to nos_application_call() using
 * the provided `nos_device` handle.
 *
 * @param[in] device nos_device handle
 *
 * @return 0 if able to successfully disable secure transport for the given
 * handle.
 */
int nos_device_disable_secure_transport(struct nos_device* device);

/**
 * Returns if secure transport is enabled on the given device handle.
 *
 * @param[in] device nos_device handle
 */
bool nos_device_secure_transport_enabled(struct nos_device* device);

#ifdef __cplusplus
}
#endif
