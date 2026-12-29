//
// ntidctl_main.c
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define NTID_CONTROL_SOCKET_PATH "/var/run/ntid.sock"

static int writeAll(int fd, const char *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        written += (size_t)n;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    // ---- restart: dung chuoi an toan bootout -> sleep -> bootstrap ----
    if (argc >= 2 && strcmp(argv[1], "restart") == 0) {
        if (geteuid() != 0) {
            fprintf(stderr, "ntidctl: 'restart' can chay bang sudo\n");
            return 1;
        }
        const char *plist = "/Library/LaunchDaemons/com.lzhoang2801.ntidd.plist";
        const char *wplist = "/Library/LaunchDaemons/com.duytuongfw.ntidd.watchdog.plist";
        int only_daemon = (argc >= 3 && strcmp(argv[2], "daemon") == 0);

        if (!only_daemon) {
            printf("[restart] dung watchdog\n");
            fflush(stdout);
            (void)system("/bin/launchctl bootout system/com.duytuongfw.ntidd.watchdog 2>/dev/null");
        }
        printf("[restart] bootout ntidd\n");
        fflush(stdout);
        (void)system("/bin/launchctl bootout system/com.lzhoang2801.ntidd 2>/dev/null");
        sleep(5);

        /* don trang thai cu: socket/marker/bo dem cua watchdog.
           KHONG xoa /var/run/ntidd.lock (dang giu flock singleton). */
        (void)system("/bin/rm -f /var/run/ntid.sock /var/run/ntidd.sleeping "
                     "/var/run/ntidd-watchdog.last /var/run/ntidd-watchdog.last.fails "
                     "/var/run/ntidd-watchdog.last.pause 2>/dev/null");

        char buf[512];
        snprintf(buf, sizeof(buf), "/bin/launchctl bootstrap system %s", plist);
        if (system(buf) != 0)
            fprintf(stderr, "[restart] bootstrap ntidd tra ve loi\n");
        sleep(3);

        if (!only_daemon) {
            printf("[restart] bat lai watchdog\n");
            fflush(stdout);
            snprintf(buf, sizeof(buf), "/bin/launchctl bootstrap system %s", wplist);
            if (system(buf) != 0)
                fprintf(stderr, "[restart] bootstrap watchdog tra ve loi (co the chua cai)\n");
            sleep(1);
        }

        printf("[restart] xong, trang thai:\n");
        fflush(stdout);
        (void)system("/usr/local/bin/ntidctl status");
        return 0;
    }

    char cmd[256] = {0};
    if (argc < 2) {
        strlcpy(cmd, "status", sizeof(cmd));
    } else {
        for (int i = 1; i < argc; i++) {
            if (i > 1)
                strlcat(cmd, " ", sizeof(cmd));
            strlcat(cmd, argv[i], sizeof(cmd));
        }
    }
    strlcat(cmd, "\n", sizeof(cmd));

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strlcpy(addr.sun_path, NTID_CONTROL_SOCKET_PATH, sizeof(addr.sun_path));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "ntidctl: failed to connect to %s: %s\n", NTID_CONTROL_SOCKET_PATH, strerror(errno));
        close(fd);
        return 1;
    }

    if (writeAll(fd, cmd, strlen(cmd)) != 0) {
        perror("write");
        close(fd);
        return 1;
    }

    char resp[4096];
    for (;;) {
        ssize_t n = read(fd, resp, sizeof(resp) - 1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        resp[n] = '\0';
        fputs(resp, stdout);
    }

    close(fd);
    return 0;
}
