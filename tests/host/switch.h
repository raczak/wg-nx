/* The few libnx names the library uses, for host tests. */
#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
typedef uint32_t Handle;
typedef uint32_t Result;
typedef int64_t s64;
typedef uint64_t u64;
#define INVALID_HANDLE 0U
#define InfoType_ResourceLimit 9
#define LimitableResource_Threads 2
#define R_SUCCEEDED(r) ((r) == 0)
#define R_FAILED(r) ((r) != 0)
static inline void randomGet(void* out, size_t len) { arc4random_buf(out, len); }
static inline Result svcGetInfo(void* out, uint32_t id, Handle handle, uint64_t sub) { (void)out; (void)id; (void)handle; (void)sub; return 1; }
static inline Result svcGetResourceLimitCurrentValue(void* out, Handle h, int which) { (void)out; (void)h; (void)which; return 1; }
static inline Result svcGetResourceLimitLimitValue(int64_t* out, Handle h, int which) { *out = 64; (void)h; (void)which; return 0; }
static inline Result svcCloseHandle(Handle h) { (void)h; return 0; }
