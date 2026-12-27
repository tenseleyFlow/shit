// SPDX-License-Identifier: AGPL-3.0-or-later
#include <CoreServices/CoreServices.h>
#include <assert.h>
#include <dispatch/dispatch.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { N = 200 };
extern char **environ;
static int seen[N], prior, drops, rewritten, middle;

static void receive(ConstFSEventStreamRef stream, void *ctx, size_t n, void *paths,
                    const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) {
    for (size_t j = 0; j < n; j++) {
        const char *path = ((char **)paths)[j];
        const char *base = strrchr(path, '/');
        if (flags[j] & (kFSEventStreamEventFlagMustScanSubDirs |
                        kFSEventStreamEventFlagKernelDropped | kFSEventStreamEventFlagUserDropped))
            drops++;
        if (!base) continue;
        int i;
        if (sscanf(base, "/b%d", &i) == 1 && i >= 0 && i < N &&
            (flags[j] & kFSEventStreamEventFlagItemRemoved)) {
            seen[i] = 1;
            FILE *f = fopen(path, "r");
            if (f) {
                if (fgetc(f) == 'A') prior++;
                fclose(f);
            }
        } else if (!strcmp(base, "/edit") && (flags[j] & kFSEventStreamEventFlagItemModified)) {
            rewritten++;
            FILE *f = fopen(path, "r");
            if (f) {
                if (fgetc(f) == 'B') middle++;
                fclose(f);
            }
        }
    }
}

static void put(const char *path, char c) {
    FILE *f = fopen(path, "w");
    assert(f && fputc(c, f) == c && !fclose(f));
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(void) {
    char tmp[] = "/private/tmp/m7.events.XXXXXX";
    assert(mkdtemp(tmp) && !chdir(tmp));
    CFStringRef path = CFStringCreateWithCString(NULL, tmp, kCFStringEncodingUTF8);
    CFArrayRef paths = CFArrayCreate(NULL, (const void **)&path, 1, &kCFTypeArrayCallBacks);
    double delta[N] = {0};
    char b[32];
    // ABBA blocks of 100, each with fresh files.
    for (int block = 0; block < 4; block++) {
        int watch = block == 1 || block == 2;
        int offset = block < 2 ? 0 : N / 2;
        for (int i = offset; i < offset + N / 2; i++) {
            snprintf(b, sizeof b, "b%d", i);
            put(b, 'A');
        }
        put("edit", 'A');
        FSEventStreamRef stream = NULL;
        dispatch_queue_t queue = dispatch_queue_create("m7", NULL);
        if (watch) {
            stream = FSEventStreamCreate(NULL, receive, NULL, paths, kFSEventStreamEventIdSinceNow,
                                         0.01, kFSEventStreamCreateFlagFileEvents);
            assert(stream);
            FSEventStreamSetDispatchQueue(stream, queue);
            assert(FSEventStreamStart(stream));
            put("edit", 'B');
            put("edit", 'C');
        }
        for (int i = offset; i < offset + N / 2; i++) {
            snprintf(b, sizeof b, "b%d", i);
            char *args[] = {"/bin/rm", b, NULL};
            pid_t pid;
            int status;
            uint64_t t = clock_gettime_nsec_np(CLOCK_MONOTONIC);
            assert(!posix_spawn(&pid, args[0], NULL, NULL, args, environ));
            assert(waitpid(pid, &status, 0) == pid && status == 0);
            delta[i] += (watch ? 1.0 : -1.0) * (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t) / 1000.;
        }
        if (watch) {
            usleep(200000);
            FSEventStreamFlushSync(stream);
            FSEventStreamStop(stream);
            FSEventStreamInvalidate(stream);
            FSEventStreamRelease(stream);
            dispatch_sync(queue, ^{});
        }
        dispatch_release(queue);
    }
    int total = 0;
    for (int i = 0; i < N; i++) total += seen[i];
    qsort(delta, N, sizeof(double), compare);
    printf("rm pairs=%d delta_us=%.1f/%.1f removed_paths=%d old=%d drops=%d\n",
           N, delta[99], delta[197], total, prior, drops);
    printf("A->B->C pairs=2 modified_callbacks=%d read_B=%d\n", rewritten, middle);
    assert(!unlink("edit") && !chdir("/") && !rmdir(tmp));
}
