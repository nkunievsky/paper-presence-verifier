/* Fixed statement: each of three committed YuNet output maps has a qualifying
 * face. Only the SHA-256 of the complete window is written to the journal. */
#include <stdint.h>
#include <string.h>
#include "domains.h"
typedef uint32_t u32;
#define PTR(p) ((u32)(uintptr_t)(p))
extern u32 camera_call(u32, u32, u32, u32, u32, u32, u32, u32);
extern int decide_yunet(const float *, int, int, float *);
struct Frame {
    u32 width, height;
    float values[12600];
};
struct Window {
    unsigned char domain[32], salt[32];
    struct Frame frames[3];
};
#define PAD(n) (((n) + 72) / 64 * 64)
static union {
    struct Window window;
    unsigned char bytes[PAD(sizeof(struct Window))];
} data;
static const u32 iv[8] = {0x67e6096a, 0x85ae67bb, 0x72f36e3c, 0x3af54fa5,
                          0x7f520e51, 0x8c68059b, 0xabd9831f, 0x19cde05b};
static void digest(unsigned char *bytes, unsigned n, u32 out[8]) {
    const unsigned padded = PAD(n);
    bytes[n] = 0x80;
    for (unsigned j = 0; j < 4; j++)
        bytes[padded - 1 - j] = (n * 8) >> (8 * j);
    const u32 *state = iv;
    for (unsigned offset = 0; offset < padded;) {
        unsigned blocks = (padded - offset) / 64;
        if (blocks > 128)
            blocks = 128;
        camera_call(3, PTR(out), PTR(state), PTR(bytes + offset), PTR(bytes + offset + 32),
                    blocks, 0, 0);
        offset += 64 * blocks;
        state = out;
    }
}
static void fail(void) {
    camera_call(0, 256, PTR(iv), 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
void guest_main(void) {
    memcpy(data.window.domain, domain, 32);
    for (unsigned pos = 32; pos < sizeof(struct Window);) {
        unsigned size = sizeof(struct Window) - pos;
        if (size > 1024)
            size = 1024;
        if (camera_call(2, PTR(data.bytes + pos), size,
                        PTR("risc0_zkvm_platform::syscall::nr::SYS_READ"), 0, size, 0,
                        12) != size)
            fail();
        pos += size;
    }
    float box[4];
    for (unsigned j = 0; j < 3; j++) {
        struct Frame *f = &data.window.frames[j];
        if (decide_yunet(f->values, f->width, f->height, box) != 1)
            fail();
    }
    u32 root[PAD(32) / 4] = {0}, output[PAD(98) / 4] = {0}, result[8];
    digest(data.bytes, sizeof(struct Window), root);
    camera_call(2, 0, 0, PTR("risc0_zkvm_platform::syscall::nr::SYS_WRITE"), 3, PTR(root), 32,
                16);
    memcpy(output, output_tag, 32);
    digest((unsigned char *)root, 32, output + 8);
    ((unsigned char *)output)[96] = 2;
    digest((unsigned char *)output, 98, result);
    camera_call(0, 0, PTR(result), 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
