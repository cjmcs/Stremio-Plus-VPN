#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>

#include <ps5/kernel.h>
#include "report.h"

#ifndef PROBE_LOG_DIR
#define PROBE_LOG_DIR "/data/Stremio"
#endif

typedef struct {
  char unused[45];
  char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

int
report_capture_output(void) {
  struct stat st;
  int fd;

  mkdir(PROBE_LOG_DIR, 0755);
  fd = open(LAUNCHER_LOG, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK, 0600);
  if (fd < 0)
    return -1;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || dup2(fd, STDOUT_FILENO) < 0 ||
      dup2(fd, STDERR_FILENO) < 0) {
    if (fd > STDERR_FILENO)
      close(fd);
    return -1;
  }
  if (fd > STDERR_FILENO)
    close(fd);
  return 0;
}

void
report_begin(void) {
  unsigned fw = kernel_get_fw_version();
  report_log("launcher: starting, firmware %x.%02x, pid %d", fw >> 24, (fw >> 16) & 0xff, (int)getpid());
}

void
report_log(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  fflush(stderr);
}

void
report_fail(const char *fmt, ...) {
  static notify_request_t req;
  char line[512];
  va_list ap;

  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  report_log("%s", line);
  snprintf(req.message, sizeof(req.message), "WireGuard sidecar did not start:\n%s\nDetails: " LAUNCHER_LOG, line);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}
