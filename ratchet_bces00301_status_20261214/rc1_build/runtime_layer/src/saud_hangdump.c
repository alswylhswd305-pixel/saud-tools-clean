/* ---------------------------------------------------------------------------------------------------------------
 * saud_hangdump.c -- SAUD hang diagnosis, guest side (2026-12-04). Own code; no RPCS3/GPL code.
 *
 * Compiled into every converted game by the SAUD runtime layer (saud.autoconv project stage adds it to
 * saud_runtime_layer.cmake). It only READS the runtime's own tables -- nothing in the shared ps3recomp runtime is
 * changed:
 *   g_ppu_threads[]   (runtime/syscalls/sys_ppu_thread.c) every guest PPU thread: name, state, host thread id, its
 *                     ppu_context (cia, lr, r3..r11), prof_pc (last syscall/HLE call site), blocked flag
 *   g_hle_inflight[]  (runtime/ppu/ppu_hle.cpp) the HLE function each guest thread is inside right now
 *
 * A watcher thread polls the file named by SAUD_HANGDUMP_TRIGGER every 250 ms. The engine writes a sequence number
 * into it when a game stalls; for every new number this writes SAUD_HANGDUMP_DIR/guest_threads_<n>.txt, one line per
 * guest thread (key=value, '|' separated). A thread blocked in a syscall still holds the syscall number in r11 and its
 * arguments in r3..r8, and a thread inside an HLE call has its name in g_hle_inflight: together they say what it waits
 * for. The engine (saud.hangdump) joins the dump with the host call stacks of every thread (saud.hoststack: lifted guest
 * functions func_<address> and SPU functions by name), so the report says where each thread waits or spins.
 *
 * Reads are unlocked snapshots (the threads keep running between fields): good for diagnosis, never used for control.
 * Off switch: SAUD_HANGDUMP_OFF=1 (no watcher thread). Without SAUD_HANGDUMP_TRIGGER nothing starts either.
 * -------------------------------------------------------------------------------------------------------------*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "sys_ppu_thread.h"      /* ppu_thread_info, g_ppu_threads, PPU_THREAD_MAX, PPU_THREAD_STATE_* */

#ifdef _WIN32
#include <windows.h>

extern const char* g_hle_inflight[64];  /* runtime/ppu/ppu_hle.cpp, indexed by ppu_context.thread_id (< 64) */

static char s_trigger[MAX_PATH], s_dir[MAX_PATH];

static long read_seq(void)
{
    FILE* f = fopen(s_trigger, "rb");
    if (!f) return 0;
    char b[32] = {0};
    size_t n = fread(b, 1, sizeof b - 1, f);
    fclose(f);
    b[n] = 0;
    return strtol(b, NULL, 10);
}

static const char* state_name(int s)
{
    switch (s) {
    case PPU_THREAD_STATE_RUNNING:  return "running";
    case PPU_THREAD_STATE_FINISHED: return "finished";
    case PPU_THREAD_STATE_DETACHED: return "detached";
    default:                        return "other";
    }
}

static void dump(long seq)
{
    char path[MAX_PATH + 64], tmp[MAX_PATH + 80];
    snprintf(path, sizeof path, "%s\\guest_threads_%ld.txt", s_dir, seq);
    snprintf(tmp, sizeof tmp, "%s.part", path);
    FILE* f = fopen(tmp, "wb");
    if (!f) { fprintf(stderr, "[saud-hangdump] cannot write %s\n", tmp); return; }
    fprintf(f, "# saud-hangdump %ld pid %lu tick_ms %llu\n", seq, (unsigned long)GetCurrentProcessId(),
            (unsigned long long)GetTickCount64());
    int n = 0;
    for (int i = 0; i < PPU_THREAD_MAX; i++) {
        volatile ppu_thread_info* t = &g_ppu_threads[i];
        const int st = t->state;
        if (st == PPU_THREAD_STATE_FREE) continue;
        char name[65]; memcpy(name, (const void*)t->name, 64); name[64] = 0;
        for (char* q = name; *q; q++) if (*q == '|' || *q == '\n' || *q == '\r') *q = ' ';
        const uint64_t tid = t->ctx.thread_id;
        const char* hle = (tid < 64) ? g_hle_inflight[tid] : NULL;
        fprintf(f, "slot=%d|guest_tid=%llu|name=%s|state=%s|host_tid=%lu|blocked=%d|cia=0x%08llX|lr=0x%08llX|"
                   "callsite=0x%08X|hle=%s|r11=%llu|r3=0x%llX|r4=0x%llX|r5=0x%llX|r6=0x%llX|r7=0x%llX|r8=0x%llX\n",
                i, (unsigned long long)tid, name, state_name(st), (unsigned long)t->host_tid, (int)t->blocked,
                (unsigned long long)(uint32_t)t->ctx.cia, (unsigned long long)(uint32_t)t->ctx.lr, (unsigned)t->prof_pc,
                hle ? hle : "-", (unsigned long long)t->ctx.gpr[11],
                (unsigned long long)t->ctx.gpr[3], (unsigned long long)t->ctx.gpr[4], (unsigned long long)t->ctx.gpr[5],
                (unsigned long long)t->ctx.gpr[6], (unsigned long long)t->ctx.gpr[7], (unsigned long long)t->ctx.gpr[8]);
        n++;
    }
    fclose(f);
    MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING);     /* the engine never sees a half-written dump */
    fprintf(stderr, "[saud-hangdump] dump %ld: %d guest thread(s) -> %s\n", seq, n, path);
}

static DWORD WINAPI watcher(LPVOID arg)
{
    (void)arg;
    long last = read_seq();          /* a number already in the file belongs to an earlier run */
    for (;;) {
        Sleep(250);
        const long s = read_seq();
        if (s > last) { last = s; dump(s); }
    }
    return 0;
}

#if defined(__clang__) || defined(__GNUC__)
__attribute__((constructor))
#endif
static void saud_hangdump_start(void)
{
    const char* off = getenv("SAUD_HANGDUMP_OFF");
    const char* trig = getenv("SAUD_HANGDUMP_TRIGGER");
    const char* dir = getenv("SAUD_HANGDUMP_DIR");
    if ((off && off[0] == '1') || !trig || !*trig || !dir || !*dir) return;
    snprintf(s_trigger, sizeof s_trigger, "%s", trig);
    snprintf(s_dir, sizeof s_dir, "%s", dir);
    CreateDirectoryA(s_dir, NULL);
    HANDLE h = CreateThread(NULL, 64 * 1024, watcher, NULL, 0, NULL);
    if (h) { CloseHandle(h); fprintf(stderr, "[saud-hangdump] watcher on: trigger %s, dumps in %s\n", s_trigger, s_dir); }
}
#endif /* _WIN32 */
