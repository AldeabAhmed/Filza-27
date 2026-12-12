# Troubleshooting

## Filza shows an empty `/var`

The escape works even though the two parents look empty. `/private/var` and `/private/var/mobile` cannot be granted, so a raw file-manager listing fails there. Filza-27 bridges them with synthetic children.

Check the console for:

```text
[FM] root /var -> 1 (first=mobile)
[FM] root /var/mobile -> 4 (first=Containers)
```

If those lines are missing, the dylib was not loaded or the hooks were not installed. Reinstall the repacked IPA and relaunch.

## `EACCES` vs `EPERM`

The self-test labels every failure:

| Result | Meaning |
|---|---|
| `EPERM: sandbox` | No sandbox extension covers the path. |
| `EACCES: owner/mode (root-owned)` | The sandbox allows it, but POSIX ownership/mode denies it. This is the normal result for `/private/var`, `/var/root`, `/var/db` and app-bundle directories. |

`EACCES` on `/private/var` is **expected** and is not a failure of the escape. The directory is `root:wheel 0755`.

## Which paths should be writable

```text
/private/var/mobile/Containers            OK  (covers all children)
/private/var/mobile/Containers/Data/Application  OK
/private/var/mobile/Containers/Shared/AppGroup   OK
/private/var/mobile/Media                 OK
/private/var/mobile/Media/DCIM            OK
/private/var/mobile/Library               OK
/private/var/mobile/Documents             OK
/private/var/mobile                       EPERM
/private/var                              EACCES
```

Use `escape finished: 3/3 core roots writable` as the quick health check.

## App crashes with EXC_BREAKPOINT / SIGTRAP

A known earlier crash came from compiling ARC-style Objective-C without ARC: objects captured by `resolveBookmarkData:`'s `__block` variables were released after the completion block's autorelease pool drained, and formatting them with `%@` trapped. The Makefile now passes `-fobjc-arc` and `-Wno-error=arc-performSelector-leaks` for Objective-C sources. Confirm the crash report is not from an old build still installed on the device.

## Provisioning profile expired

Development profiles are short-lived. When installation starts failing, regenerate the profile for `com.ahmedm.filza27`, copy it into the keychain and update `$PROFILE` in `build-jailed/repack.sh`.

## Device not visible to libimobiledevice

`ideviceinfo`, `ideviceinstaller` and similar tools do not support iOS 27. Use only:

```bash
xcrun devicectl device install app --device <ID> Filza.app
xcrun devicectl device process launch --device <ID> --console com.ahmedm.filza27
```

## `App terminated due to signal 14`

SIGALRM from the `perl alarm …` wrapper used to bound the console session. It is not an application crash. Real crashes are SIGABRT (6) or SIGSEGV (11) and produce an `.ips` report under the system crash logs domain.
