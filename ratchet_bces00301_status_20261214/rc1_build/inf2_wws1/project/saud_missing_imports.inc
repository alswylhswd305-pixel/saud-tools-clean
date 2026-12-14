/* ---------------------------------------------------------------------------------------------------------------
 * saud_missing_imports.inc -- SAUD generic HLE (any title): firmware imports that had no handler at all.
 * Always compiled (hle_pack/generic/). Own code from the public PS3 API contracts and BSD socket semantics;
 * no RPCS3/GPL code. Every NID below was checked against the name hash (saud.link_verifier.compute_nid, T-129).
 *
 * Name                       | Library       | NID        | Kind      | Here
 * cellKbRead                 | sys_io        | 0xFF0A21B7 | REAL      | (port, CellKbData*): the runtime keyboard (cellKb.c
 *                            |               |            |           | cellKbGetData, same guest layout) + the LED state below
 * cellKbSetLEDStatus         | sys_io        | 0x3F72C56E | REAL      | (port, u8 led): validated, stored, reported in .led
 * sys_prx_register_library   | sysPrxForUser | 0x42B23552 | REAL      | (lib*): records a well-formed 0x1C-byte export entry,
 *                            |               |            | (record)  | EINVAL otherwise. No guest PRX loader consumes it yet.
 * inet_addr                  | sys_net       | 0xDABBC2C0 | REAL      | BSD a / a.b / a.b.c / a.b.c.d (dec/oct/hex), INADDR_NONE
 * inet_ntoa                  | sys_net       | 0x858A930B | REAL      | "a.b.c.d" in one static guest buffer (like libnet)
 * listen                     | sys_net       | 0x28E208BB | OFFLINE   | 0 (a listener nobody can ever reach)
 * accept                     | sys_net       | 0xC94F6939 | OFFLINE   | -1 (no peer ever connects)
 * connect                    | sys_net       | 0x64F66D35 | OFFLINE   | -1 (no network: the connection never completes)
 * send                       | sys_net       | 0xDC751B40 | OFFLINE   | -1 (not connected)
 * shutdown                   | sys_net       | 0xA50777C6 | OFFLINE   | 0 for a valid fd/how, else -1
 * getsockopt                 | sys_net       | 0x5A045BD1 | OFFLINE   | writes 0 / len 4 (no option state is kept offline)
 * sys_net_show_ifconfig      | sys_net       | 0xB48636C4 | OFFLINE   | debug print "no interfaces", 0
 * sys_net_open_dump          | sys_net       | 0xAB447704 | STUB      | -1, logged once (debug packet capture not implemented)
 * sys_net_read_dump          | sys_net       | 0x89C9917C | STUB      | -1, logged once
 * sys_net_close_dump         | sys_net       | 0x44328AA2 | STUB      | -1, logged once
 * _cellGcmFunc15             | cellGcmSys    | 0x3A33C1FD | STUB      | undocumented libgcm internal; logged once, r3 untouched
 *
 * OFFLINE = the same offline network model as the runtime's ppu_sysprx.cpp (recv/poll would-block, socket() gives
 * distinct fds). errno: the runtime's _sys_net_errno_loc always reports EWOULDBLOCK (35); a -1 here reads that.
 * With PS3_NET_ONLINE set the OFFLINE handlers are NOT registered, so libs/network/sysNet.c real sockets stay in
 * charge. STUB registrations carry "[saud-stub]" in their name: the link verifier grades them YELLOW, never GREEN.
 * Before T-129 every one of these fell to the runtime's unresolved default (fake CELL_OK, nothing written), e.g.
 * inet_ntoa returned a NULL string pointer and connect "succeeded".
 * inFamous NPUA80480 (2026-12-04): call sites in the lifted code: cellKbRead 1, cellKbSetLEDStatus 1,
 * sys_prx_register_library 9, every sys_net / _cellGcmFunc15 import 0. None was hit in the logged play sessions.
 *
 * Off switch: SAUD_MISSING_IMPORTS_OFF=1.
 * -------------------------------------------------------------------------------------------------------------*/
#include <atomic>
#include <mutex>
#include <vector>
#include <string>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include "ppu_context.h"
extern "C" uint8_t* vm_base;
extern "C" void ps3_hle_register_ctx(uint32_t nid, const char* name, void (*fn)(ppu_context*));
extern "C" int32_t cellKbGetData(uint32_t port_no, void* data);   /* ps3recomp libs/input/cellKb.c (guest EA) */
extern "C" int32_t cellKbGetInfo(void* info);                     /* ps3recomp libs/input/cellKb.c (guest EA) */
extern "C" void* _sys_memalign(uint32_t align, uint32_t size);   /* ps3recomp sysPrxForUser.c: guest heap, returns EA */
static inline uint32_t guest_alloc(uint32_t size, uint32_t align) { return (uint32_t)(uintptr_t)_sys_memalign(align, size); }

namespace saud_mi {
static inline uint8_t* G(uint32_t ea) { return vm_base + ea; }
static inline bool guest_ok(uint32_t ea, uint32_t n) { return ea >= 0x10000u && ea < 0xF0000000u && ea + n > ea; }
static inline uint32_t r32(uint32_t ea) { uint32_t v; memcpy(&v, G(ea), 4); return _byteswap_ulong(v); }
static inline uint16_t r16(uint32_t ea) { uint16_t v; memcpy(&v, G(ea), 2); return _byteswap_ushort(v); }
static inline void w32(uint32_t ea, uint32_t v) { v = _byteswap_ulong(v); memcpy(G(ea), &v, 4); }
static inline void ret(ppu_context* ctx, int32_t v) { ctx->gpr[3] = (uint64_t)(int64_t)v; }
static std::mutex g_mu;

/* ------------------------------------------------------------------ sys_io: keyboard */
/* Runtime cellKb error codes (ps3recomp cellKb.h, CELL_ERROR_BASE_KB 0x80121200). */
enum : uint32_t { KB_EINVAL = 0x80121202u, KB_EUNINIT = 0x80121204u, KB_ENODEV = 0x80121205u };
enum { KB_PORTS = 2 };
static uint32_t g_led[KB_PORTS];
static uint32_t g_kb_scratch = 0;            /* 0x20-byte guest CellKbInfo scratch for the init/port probe */

static void mi_kb_read(ppu_context* ctx)       /* s32 cellKbRead(u32 port, CellKbData* data) */
{
    const uint32_t port = (uint32_t)ctx->gpr[3], d = (uint32_t)ctx->gpr[4];
    if (!d || !guest_ok(d, 0x0C + 62 * 2)) { ret(ctx, (int32_t)KB_EINVAL); return; }
    const int32_t rc = cellKbGetData(port, (void*)(uintptr_t)d);
    if (rc == 0 && port < KB_PORTS) {
        std::lock_guard<std::mutex> l(g_mu);
        w32(d + 0x00, g_led[port]);          /* the LED state the title set (cellKb.c keeps none of its own) */
    }
    ret(ctx, rc);
}
static void mi_kb_set_led(ppu_context* ctx)    /* s32 cellKbSetLEDStatus(u32 port, u8 led) */
{
    const uint32_t port = (uint32_t)ctx->gpr[3];
    const uint32_t led = (uint32_t)ctx->gpr[4] & 0xFFu;
    std::lock_guard<std::mutex> l(g_mu);
    if (!g_kb_scratch) g_kb_scratch = guest_alloc(0x20, 16);
    if (!g_kb_scratch) { ret(ctx, (int32_t)KB_EINVAL); return; }
    const int32_t rc = cellKbGetInfo((void*)(uintptr_t)g_kb_scratch);   /* +0 max_connect, +0x0C status[] u8 */
    if (rc) { ret(ctx, rc); return; }                                    /* e.g. not initialised */
    if (port >= KB_PORTS || port >= r32(g_kb_scratch) || led > 0x1Fu) { ret(ctx, (int32_t)KB_EINVAL); return; }
    if (G(g_kb_scratch + 0x0C + port)[0] == 0) { ret(ctx, (int32_t)KB_ENODEV); return; }
    g_led[port] = led;                       /* NUM 1, CAPS 2, SCROLL 4, COMPOSE 8, KANA 16 */
    ret(ctx, 0);
}

/* ------------------------------------------------------------------ sysPrxForUser */
/* s32 sys_prx_register_library(void* library). `library` is a module export entry (.lib.ent, 0x1C bytes, BE):
 *   +0x00 u8 size (0x1C) +0x02 u16 version +0x04 u16 attributes +0x06 u16 functions +0x08 u16 variables
 *   +0x0A u16 TLS variables +0x10 u32 name +0x14 u32 NID table +0x18 u32 address table
 * A well-formed entry is recorded and CELL_OK returned (that is the registration); anything else is EINVAL.
 * Same contract as the hle_pack/n22 version (2026-12-02), now generic. */
struct prx_library { std::string name; uint16_t version, functions, variables; uint32_t nids, entry; };
static std::vector<prx_library> g_prx_libs;
static void mi_prx_register_library(ppu_context* ctx)
{
    const uint32_t lib = (uint32_t)ctx->gpr[3];
    const int32_t EINVAL_ = (int32_t)0x80010002u;
    if (!lib || !guest_ok(lib, 0x1C) || G(lib)[0] != 0x1C) {
        fprintf(stderr, "[saud-hle] sys_prx_register_library(0x%08X): not a 0x1C-byte export entry -> EINVAL\n", lib);
        ret(ctx, EINVAL_);
        return;
    }
    prx_library L;
    L.version = r16(lib + 2); L.functions = r16(lib + 6); L.variables = r16(lib + 8);
    const uint32_t name = r32(lib + 0x10), addrs = r32(lib + 0x18);
    L.nids = r32(lib + 0x14); L.entry = lib;
    const uint32_t n = (uint32_t)L.functions + L.variables + r16(lib + 0x0A);
    if ((name && !guest_ok(name, 1)) || (n && (!guest_ok(L.nids, 4 * n) || !guest_ok(addrs, 4 * n)))) {
        fprintf(stderr, "[saud-hle] sys_prx_register_library(0x%08X): tables outside guest memory -> EINVAL\n", lib);
        ret(ctx, EINVAL_);
        return;
    }
    if (name) { const char* s = (const char*)G(name); L.name.assign(s, strnlen(s, 128)); }
    {
        std::lock_guard<std::mutex> l(g_mu);
        for (const prx_library& o : g_prx_libs)
            if (o.entry == lib) { ret(ctx, 0); return; }
        g_prx_libs.push_back(L);
    }
    fprintf(stderr, "[saud-hle] sys_prx_register_library: '%s' v%u recorded (%u functions, %u variables); "
            "no guest PRX module is loaded by this runtime, so nothing links against it yet\n",
            L.name.empty() ? "(unnamed)" : L.name.c_str(), L.version, L.functions, L.variables);
    ret(ctx, 0);
}

/* ------------------------------------------------------------------ sys_net: pure address helpers (REAL) */
/* BSD inet_addr: 1..4 parts, each decimal, 0-octal or 0x-hex; the last part fills the remaining bytes. */
static bool parse_inet(const char* s, uint32_t* out)
{
    uint32_t parts[4]; int np = 0;
    for (;;) {
        if (!(*s >= '0' && *s <= '9')) return false;
        uint64_t v = 0; int base = 10;
        if (*s == '0') { base = 8; s++; if (*s == 'x' || *s == 'X') { base = 16; s++; if (!isxdigit((unsigned char)*s)) return false; } }
        for (;; s++) {
            int dgt;
            if (*s >= '0' && *s <= '9') dgt = *s - '0';
            else if (base == 16 && *s >= 'a' && *s <= 'f') dgt = *s - 'a' + 10;
            else if (base == 16 && *s >= 'A' && *s <= 'F') dgt = *s - 'A' + 10;
            else break;
            if (dgt >= base) return false;
            v = v * base + dgt;
            if (v > 0xFFFFFFFFull) return false;
        }
        if (np == 4) return false;
        parts[np++] = (uint32_t)v;
        if (*s == '.') { s++; continue; }
        if (*s == 0 || *s == ' ' || *s == '\t' || *s == '\n') break;
        return false;
    }
    uint32_t a;
    switch (np) {
    case 1: a = parts[0]; break;
    case 2: if (parts[0] > 0xFF || parts[1] > 0xFFFFFF) return false; a = parts[0] << 24 | parts[1]; break;
    case 3: if (parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFFFF) return false;
            a = parts[0] << 24 | parts[1] << 16 | parts[2]; break;
    default: if (parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFF || parts[3] > 0xFF) return false;
            a = parts[0] << 24 | parts[1] << 16 | parts[2] << 8 | parts[3]; break;
    }
    *out = a;                                /* network order == the big-endian register value on the PS3 */
    return true;
}
static void mi_inet_addr(ppu_context* ctx)     /* in_addr_t inet_addr(const char* cp) */
{
    const uint32_t cp = (uint32_t)ctx->gpr[3];
    uint32_t a = 0xFFFFFFFFu;                /* INADDR_NONE */
    if (cp && guest_ok(cp, 1)) {
        char buf[64]; const char* s = (const char*)G(cp);
        size_t n = strnlen(s, sizeof buf - 1); memcpy(buf, s, n); buf[n] = 0;
        if (!parse_inet(buf, &a)) a = 0xFFFFFFFFu;
    }
    ctx->gpr[3] = (uint64_t)a;
}
static uint32_t g_ntoa_buf = 0;
static void mi_inet_ntoa(ppu_context* ctx)     /* char* inet_ntoa(struct in_addr in), `in` by value in r3 */
{
    const uint32_t a = (uint32_t)ctx->gpr[3];
    std::lock_guard<std::mutex> l(g_mu);
    if (!g_ntoa_buf) g_ntoa_buf = guest_alloc(16, 16);
    if (!g_ntoa_buf) { ctx->gpr[3] = 0; return; }
    snprintf((char*)G(g_ntoa_buf), 16, "%u.%u.%u.%u", a >> 24, (a >> 16) & 0xFF, (a >> 8) & 0xFF, a & 0xFF);
    ctx->gpr[3] = (uint64_t)g_ntoa_buf;
}

/* ------------------------------------------------------------------ sys_net: offline model */
static inline int32_t S32(ppu_context* ctx, int r) { return (int32_t)(uint32_t)ctx->gpr[r]; }
static void mi_listen(ppu_context* ctx)   { ret(ctx, S32(ctx, 3) < 0 ? -1 : 0); }
static void mi_accept(ppu_context* ctx)   { ret(ctx, -1); }
static void mi_connect(ppu_context* ctx)  { ret(ctx, -1); }
static void mi_send(ppu_context* ctx)     { ret(ctx, -1); }
static void mi_shutdown(ppu_context* ctx) { ret(ctx, (S32(ctx, 3) < 0 || (uint32_t)ctx->gpr[4] > 2) ? -1 : 0); }
static void mi_getsockopt(ppu_context* ctx)  /* (s, level, optname, void* optval, socklen_t* optlen) */
{
    const uint32_t val = (uint32_t)ctx->gpr[6], len = (uint32_t)ctx->gpr[7];
    if (S32(ctx, 3) < 0 || !guest_ok(val, 4) || !guest_ok(len, 4) || r32(len) < 4) { ret(ctx, -1); return; }
    w32(val, 0); w32(len, 4);
    ret(ctx, 0);
}
static void mi_show_ifconfig(ppu_context* ctx)
{
    fprintf(stderr, "[saud-hle] sys_net_show_ifconfig: offline model, no network interfaces\n");
    ret(ctx, 0);
}

/* ------------------------------------------------------------------ STUBS (clearly marked, graded YELLOW) */
static std::atomic<unsigned> g_stub_log{0};
static void stub_log(const char* name)
{
    if (g_stub_log++ < 16) fprintf(stderr, "[saud-stub] %s called: NOT IMPLEMENTED (stub)\n", name);
}
static void mi_open_dump(ppu_context* ctx)  { stub_log("sys_net_open_dump");  ret(ctx, -1); }
static void mi_read_dump(ppu_context* ctx)  { stub_log("sys_net_read_dump");  ret(ctx, -1); }
static void mi_close_dump(ppu_context* ctx) { stub_log("sys_net_close_dump"); ret(ctx, -1); }
static void mi_gcm_func15(ppu_context* ctx) { stub_log("_cellGcmFunc15"); (void)ctx; }
} /* namespace saud_mi */

static void saud_register_generic_missing_imports(void)
{
    { const char* e = getenv("SAUD_MISSING_IMPORTS_OFF"); if (e && e[0] == '1') return; }
    ps3_hle_register_ctx(0xFF0A21B7u, "cellKbRead[saud-generic]", saud_mi::mi_kb_read);
    ps3_hle_register_ctx(0x3F72C56Eu, "cellKbSetLEDStatus[saud-generic]", saud_mi::mi_kb_set_led);
    ps3_hle_register_ctx(0x42B23552u, "sys_prx_register_library[saud-generic]", saud_mi::mi_prx_register_library);
    ps3_hle_register_ctx(0xDABBC2C0u, "inet_addr[saud-generic]", saud_mi::mi_inet_addr);
    ps3_hle_register_ctx(0x858A930Bu, "inet_ntoa[saud-generic]", saud_mi::mi_inet_ntoa);
    if (!getenv("PS3_NET_ONLINE")) {
        ps3_hle_register_ctx(0x28E208BBu, "listen[saud-offline]", saud_mi::mi_listen);
        ps3_hle_register_ctx(0xC94F6939u, "accept[saud-offline]", saud_mi::mi_accept);
        ps3_hle_register_ctx(0x64F66D35u, "connect[saud-offline]", saud_mi::mi_connect);
        ps3_hle_register_ctx(0xDC751B40u, "send[saud-offline]", saud_mi::mi_send);
        ps3_hle_register_ctx(0xA50777C6u, "shutdown[saud-offline]", saud_mi::mi_shutdown);
        ps3_hle_register_ctx(0x5A045BD1u, "getsockopt[saud-offline]", saud_mi::mi_getsockopt);
    }
    ps3_hle_register_ctx(0xB48636C4u, "sys_net_show_ifconfig[saud-offline]", saud_mi::mi_show_ifconfig);
    ps3_hle_register_ctx(0xAB447704u, "sys_net_open_dump[saud-stub]", saud_mi::mi_open_dump);
    ps3_hle_register_ctx(0x89C9917Cu, "sys_net_read_dump[saud-stub]", saud_mi::mi_read_dump);
    ps3_hle_register_ctx(0x44328AA2u, "sys_net_close_dump[saud-stub]", saud_mi::mi_close_dump);
    ps3_hle_register_ctx(0x3A33C1FDu, "_cellGcmFunc15[saud-stub]", saud_mi::mi_gcm_func15);
}
