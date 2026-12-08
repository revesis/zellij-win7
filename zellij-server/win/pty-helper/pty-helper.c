/* zellij-pty-helper - run a pane's command on a real pty, relaying raw bytes.
 *
 * Why this exists: Windows 7 has no ConPTY, and a native Windows process (zellij's
 * server) cannot make a Cygwin/MSYS program see a tty — winpty emulates a console
 * instead, which loses screen-level operations (`clear`, Ctrl-L, full-screen apps).
 * Cygwin/MSYS has real ptys, but only a process running on that runtime can create
 * one, hence this helper.
 *
 * It is built *for the MSYS2 ABI* (imports msys-2.0.dll, the same runtime as Git
 * Bash) and simply:
 *
 *     forkpty()                       -> the child gets a genuine pty
 *     stdin  (pipe from zellij) -> pty master
 *     pty master -> stdout (pipe to zellij)
 *
 * so the pane's program sees isatty() == true, real termios, real SIGWINCH, and
 * whatever VT sequences it writes reach zellij untouched.
 *
 * usage: zellij-pty-helper --size COLSxROWS -- command [args...]
 *
 * environment:
 *   PTY_SIZE_FILE  path of a file holding "rows cols"; polled, applied via TIOCSWINSZ
 *   PTY_DEBUG      when set, append diagnostics to pty-helper.log next to the exe
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int g_master = -1;

static void plog(const char *fmt, ...)
{
    va_list ap;
    FILE *f;

    if (!getenv("PTY_DEBUG")) return;
    f = fopen("pty-helper.log", "a");
    if (!f) return;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static void apply_size_file(const char *path)
{
    char buf[64];
    int fd, n, rows = 0, cols = 0;
    struct winsize ws;

    if (!path) return;
    fd = open(path, O_RDONLY);
    if (fd < 0) return;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = 0;
    if (sscanf(buf, "%d %d", &rows, &cols) != 2) return;
    if (ioctl(g_master, TIOCGWINSZ, &ws) != 0) return;
    if (ws.ws_row == rows && ws.ws_col == cols) return;
    ws.ws_row = (unsigned short)rows;
    ws.ws_col = (unsigned short)cols;
    ioctl(g_master, TIOCSWINSZ, &ws);
}

static int write_all(int fd, const char *data, int len)
{
    int written = 0;

    while (written < len) {
        int n = (int)write(fd, data + written, (size_t)(len - written));
        if (n > 0) {
            written += n;
            continue;
        }
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int i = 1, cols = 80, rows = 24, stdin_open = 1, status = 0;
    const char *env_cols = getenv("COLUMNS");
    const char *env_rows = getenv("LINES");
    const char *size_file = getenv("PTY_SIZE_FILE");
    pid_t child;

    if (env_cols) cols = atoi(env_cols);
    if (env_rows) rows = atoi(env_rows);
    while (i < argc && argv[i][0] == '-') {
        if (!strcmp(argv[i], "--")) {
            i++;
            break;
        }
        if (!strcmp(argv[i], "--size") && i + 1 < argc) {
            int w = 0, h = 0;
            if (sscanf(argv[i + 1], "%dx%d", &w, &h) == 2 && w > 0 && h > 0) {
                cols = w;
                rows = h;
            }
            i += 2;
            continue;
        }
        i++;
    }
    if (i >= argc) {
        fprintf(stderr, "usage: zellij-pty-helper [--size COLSxROWS] -- command [args...]\n");
        return 2;
    }

    plog("start: %dx%d %s", cols, rows, argv[i]);
    {
        struct winsize ws;
        ws.ws_row = (unsigned short)rows;
        ws.ws_col = (unsigned short)cols;
        ws.ws_xpixel = 0;
        ws.ws_ypixel = 0;
        child = forkpty(&g_master, NULL, NULL, &ws);
    }
    if (child < 0) {
        perror("zellij-pty-helper: forkpty");
        return 2;
    }
    if (child == 0) {
        execvp(argv[i], &argv[i]);
        fprintf(stderr, "zellij-pty-helper: exec %s: %s\n", argv[i], strerror(errno));
        _exit(127);
    }
    plog("forkpty: child=%d master=%d", (int)child, g_master);

    for (;;) {
        struct pollfd fds[2];
        int stdin_idx = -1, master_idx, nfds = 0, ready;
        char buf[8192];
        int n;

        if (stdin_open) {
            stdin_idx = nfds;
            fds[nfds].fd = 0;
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            nfds++;
        }
        master_idx = nfds;
        fds[nfds].fd = g_master;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        nfds++;

        ready = poll(fds, (nfds_t)nfds, 250);
        if (ready > 0) {
            if (stdin_idx >= 0 && (fds[stdin_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                n = (int)read(0, buf, sizeof(buf));
                if (n > 0) {
                    if (write_all(g_master, buf, n) < 0) stdin_open = 0;
                } else {
                    /* zellij closed the pane's input end: stop feeding, keep relaying out. */
                    stdin_open = 0;
                }
            }
            if (fds[master_idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                n = (int)read(g_master, buf, sizeof(buf));
                if (n > 0) {
                    if (write_all(1, buf, n) < 0) break;
                } else {
                    break; /* the child side is gone */
                }
            }
        }
        apply_size_file(size_file);
    }

    close(g_master);
    if (waitpid(child, &status, 0) != child) status = 0;
    plog("exit: status=%d", status);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 0;
}
