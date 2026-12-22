#ifndef FPC_USB_H
#define FPC_USB_H

#include "fpc_transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Create a libusb-1.0 transport targeting FPC Disum sensors (10a5:9200 and
 * 10a5:9201). Pass vid=0, pid=0 to match either supported PID automatically.
 */
FpcTransport *fpc_usb_transport_new(uint16_t vid, uint16_t pid, bool debug);

/*
 * Return the product ID (0x9200 / 0x9201) of a matching attached USB sensor
 * without opening or claiming it, or 0 if not present.
 */
uint16_t fpc_usb_find_pid(uint16_t vid, uint16_t pid);

/*
 * Check whether a matching USB sensor is currently attached without opening
 * or claiming it.
 */
bool fpc_usb_device_present(uint16_t vid, uint16_t pid);

#ifdef __cplusplus
}
#endif

#endif /* FPC_USB_H */
