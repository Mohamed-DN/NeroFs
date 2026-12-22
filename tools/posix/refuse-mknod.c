// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
//
// LD_PRELOAD library for pjdfstest.sh: fifos, devices and sockets cannot be created. The real call
// runs first, so every other error (EEXIST, EACCES, ENAMETOOLONG, ...) stays as it is; a node that
// was created is removed again and the call answers EOPNOTSUPP, as it does over a mount of NeroFS.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int refuse(int fd, const char *path) {
    unlinkat(fd, path, 0);
    errno = EOPNOTSUPP;
    return -1;
}

int mknodat(int fd, const char *path, mode_t mode, dev_t dev) {
    int (*real)(int, const char *, mode_t, dev_t) = dlsym(RTLD_NEXT, "mknodat");
    int r = real(fd, path, mode, dev);
    return r == 0 && !S_ISREG(mode) ? refuse(fd, path) : r;
}

int mknod(const char *path, mode_t mode, dev_t dev) { return mknodat(AT_FDCWD, path, mode, dev); }

int mkfifoat(int fd, const char *path, mode_t mode) { return mknodat(fd, path, mode | S_IFIFO, 0); }

int mkfifo(const char *path, mode_t mode) { return mkfifoat(AT_FDCWD, path, mode); }

int bind(int sock, const struct sockaddr *addr, socklen_t len) {
    int (*real)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "bind");
    int r = real(sock, addr, len);
    if (r == 0 && addr->sa_family == AF_UNIX)
        return refuse(AT_FDCWD, ((const struct sockaddr_un *)addr)->sun_path);
    return r;
}
