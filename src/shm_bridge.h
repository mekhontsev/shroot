#ifndef MD_SHM_BRIDGE_H
#define MD_SHM_BRIDGE_H
struct md_shm_bridge;
struct md_task_snapshot;
/* Worker-owned, lazy, event-driven resource channels. No work per pixel/frame. */
int md_shm_bridge_connect(struct md_shm_bridge **,const struct md_task_snapshot *,int stream);
/* Both descriptors belong to the request. Only the captured stream may
 * receive the grant; no bridge state is accessed at completion. */
int md_shm_bridge_hello(int stream,int channel,const void *address,unsigned length);
int md_shm_bridge_pollfd(const struct md_shm_bridge *);
int md_shm_bridge_dispatch(struct md_shm_bridge *);
void md_shm_bridge_close(struct md_shm_bridge *);
#endif
