# Architecture

## Overview

Filza-27 is a modified version of Filza Jailed that works with the new sandbox escape on iOS 27.x. It gives Filza read/write access to the mobile-owned parts of `/private/var`.

## Components

| File | Responsibility |
|---|---|
| `Filza27Tweak/Tweak.m` | Root-helper hooks, file-manager bridges |
| `Filza27Tweak/Filza27Escape.m` | Grant orchestration, read/write probes, self-test |
| `Filza27Tweak/Hotd0gShim.m` | Forged bookmark/XPC client, Photos and LocalStorage provider routes |
| `build-jailed/repack.sh` | Sign and install |

## Supported iOS

iOS 27.x through the hotd0g/blobswap sandbox escape.

## How the escape works

`Hotd0gShim` speaks to `com.apple.siri.VoiceShortcuts.xpc` (`siriactionsd`). That service resolves bookmarks through `-resolveBookmarkData:completion:` without requiring `allowFileBookmarksAccess`.

A bookmark fetched for `/private/var/mobile/Library/Mobile Documents/com~apple~CloudDocs` is used as a carrier: its `fp:/<blob>/<provider>/<domain>/<item>` identifier is rebuilt with a different provider and item while the blob and domain are reused verbatim.

Two provider routes are used:

- **PhotosFileProvider** — a relative item such as `../../../../../Containers` traverses out of the provider container and resolves to a grant covering the whole subtree. This yields read/write for `/private/var/mobile/Containers` and `/private/var/mobile/Media`.
- **LocalStorage** — `fid=<inode>` addresses a provider item by inode, which works for paths that cannot be stat'd normally. This yields read/write for `/private/var/mobile/Library`.

The returned token is a sandbox extension. It is consumed inside Filza with `sandbox_extension_consume()`, so from that moment the process's own file calls see the granted paths.

Extensions are per-process: they apply only to Filza.

## Grant order in `filza27_sandbox_escape()`

1. Connect to the XPC service.
2. Grant `/private/var/mobile/Containers` read/write — a grant on a directory covers its subtree, so this makes every app data container and App Group writable.
3. Grant `/private/var/mobile/Library` through LocalStorage `fid=`.
4. Grant `/private/var/mobile/Media`.
5. Add read-only anchors for `/private/var/mobile/Containers/Data`, `/Shared` and `/private/var/containers/Bundle/Application`.
6. Run the self-test and log the result.

## Why a directory bridge is needed

`/private/var` and `/private/var/mobile` cannot be granted, and POSIX ownership prevents creating anything at the data-volume root. Filza therefore cannot open those two directories, and a browser starting at `/var` looks empty even though its children are granted.

`Tweak.m` hooks `contentsOfDirectoryAtPath:error:` on `TGRootFileManager` and `NSFileManager`, plus `attributesOfItemAtPath:error:` and both `fileExistsAtPath:` variants on `NSFileManager`. When the real listing of one of the two parents is empty, the hooks return synthetic children:

- `/var` → `mobile`
- `/var/mobile` → `Containers`, `Media`, `Library`, `Documents`

Opening any child works because the child itself is covered by a consumed extension.

## What is not granted

| Path | Why |
|---|---|
| `/private/var` itself | root:wheel, 0755 |
| `/private/var/root`, `/var/db`, `/var/keychains` | root-owned |
| `/private/var/containers/Bundle/Application` | root-owned subtree |
| `/` and `/private` | no bookmark resolves above `/private/var/mobile` |
