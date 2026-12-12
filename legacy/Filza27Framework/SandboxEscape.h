//
//  SandboxEscape.h
//  Filza-27
//
//  Public entry point for the hotd0g / blobswap sandbox escape.
//  Grants the Filza-27 process read/write access to the mobile-owned
//  subtrees of /private/var (Containers, Media, Library).
//

#ifndef FILZA27_SANDBOX_ESCAPE_H
#define FILZA27_SANDBOX_ESCAPE_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/// YES when the running OS is in the range the escape was built for
/// (iOS 15.0 and later). The legacy tfp0 kernel exploit covers iOS 11-12 only.
bool filza27_supports_sandbox_escape(void);

/// Run the escape once and grant read/write to the default mobile roots:
///   /private/var/mobile/Containers/Data
///   /private/var/mobile/Containers/Shared
///   /private/var/mobile/Media
///   /private/var/mobile/Library
/// Returns the number of roots that became accessible (0 on total failure).
int filza27_sandbox_escape(void);

/// Result of the last filza27_sandbox_escape() call:
///   -100 while it has not run yet, a negative error code on failure,
///   otherwise the number of roots (0-4) that became accessible.
int filza27_last_escape_result(void);

/// Grant one extra path on demand. Media/Containers go through the
/// PhotosFileProvider traversal; everything else through LocalStorage fid=<inode>.
/// Returns 0 on success, negative on failure.
int filza27_sandbox_grant(const char *path);

/// Convenience probe: YES when the calling process can read and write `path`.
bool filza27_path_accessible(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* FILZA27_SANDBOX_ESCAPE_H */
