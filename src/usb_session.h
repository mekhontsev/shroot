#ifndef MD_USB_SESSION_H
#define MD_USB_SESSION_H
struct md_device_files;
struct md_device_provider;
/* The launching worker keeps files alive until md_device_provider_stop. */
int md_usb_session_start(const char *,struct md_device_files *,struct md_device_provider **);
#endif
