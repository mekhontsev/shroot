#ifndef MD_INPUT_DEVICES_H
#define MD_INPUT_DEVICES_H
#include "control_file.h"
#include <linux/input.h>
#include <stdint.h>

enum { MD_INPUT_PHYSICAL=32, MD_INPUT_DEVICES=64, MD_INPUT_QUEUE=256, MD_INPUT_EFFECTS=16 };
struct md_input_description {
    char name[128];
    struct input_id id;
    uint8_t keys[(KEY_CNT+7)/8];
    uint8_t axes[(ABS_CNT+7)/8];
    struct input_absinfo abs[ABS_CNT];
    int rumble;
};
struct md_input_capabilities {
    uint8_t events[(EV_CNT+7)/8],feedback[(FF_CNT+7)/8];
};
struct md_input_capabilities md_input_capabilities(const struct md_input_description *);
struct md_input_rumble {
    unsigned device, effect;
    uint16_t strong, weak, milliseconds, delay;
    unsigned repeats;
};
struct md_input_bus;
struct md_input_backend {
    void *context;
    void *(*retain)(void *);
    void (*release)(void *);
    void (*output)(void *,const struct input_event *);
    long (*effect)(void *,const struct ff_effect *,const struct ff_effect *,int erase,struct md_control_pending **);
    unsigned effects;
    const char *physical_path;
};
enum { MD_INPUT_PHYSICAL_PATH=32 };
/* The backend owns an explicit path; otherwise both device views use the
 * same slot-derived identity. The fallback buffer belongs to the caller. */
const char *md_input_physical_path(unsigned,const struct md_input_backend *,char [MD_INPUT_PHYSICAL_PATH]);
/* output() must enqueue without blocking. It runs under the short device lock;
 * it must not call back into the bus. wake_fd is duplicated, never borrowed. */
int md_input_bus_new(int wake_fd,void (*output)(void *,const struct md_input_rumble *),
    void *context,struct md_input_bus **);
struct md_input_bus *md_input_bus_retain(struct md_input_bus *);
void md_input_bus_release(struct md_input_bus *);
int md_input_add(struct md_input_bus *,unsigned slot,const struct md_input_description *);
int md_input_add_backend(struct md_input_bus *,unsigned,const struct md_input_description *,const struct md_input_backend *);
int md_input_remove(struct md_input_bus *,unsigned slot);
int md_input_frame(struct md_input_bus *,unsigned slot,const struct input_event *,size_t count);
void md_input_neutralize_physical(struct md_input_bus *);
/* Detach all readers under the bus lock. The publisher retires the returned
 * slots outside the lock, without maintaining a second device inventory. */
uint64_t md_input_disconnect(struct md_input_bus *);
int md_input_description(struct md_input_bus *,unsigned slot,struct md_input_description *);
/* Returns a retained node; its open() creates an independent event queue.
 * Evdev and joydev are two views of one device, not two input sources. */
int md_input_node(struct md_input_bus *,unsigned slot,int joystick,struct md_control_file *);
static inline unsigned md_input_minor(unsigned slot,int joystick) {
    return slot<32 ? slot+(joystick ? 0 : 64) : 256+(slot-32)*2+(joystick ? 1 : 0);
}
#endif
