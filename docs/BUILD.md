# Build guide

## Prerequisites

- macOS with Xcode command-line tools and an iOS SDK.
- [Theos](https://theos.dev) installed; this project was built with `THEOS=/opt/theos`.
- An Apple Development certificate in the keychain (`Apple Development: …`).
- A provisioning profile whose application identifier is **`9BN79LUF9A.com.ahmedm.filza27`** (or your own team/bundle ID — see below).
- A clean **Filza 4.0.0** IPA, supplied by you. This repository does not redistribute the app.
- A USB-connected device with Developer Mode enabled. `xcrun devicectl` is required; `idevice*` tools do not see iOS 27 devices.

## 1. Build the dylib

```bash
export THEOS=/opt/theos
cd Filza27Tweak
make clean && make -j4
```

Output:

```text
.theos/obj/debug/FilzaApplySandboxExt.dylib   (arm64 + arm64e)
```

The Objective-C files are compiled with ARC (`-fobjc-arc`). Without ARC, autoreleased objects captured by the asynchronous bookmark completion block are freed too early and the app traps with `EXC_BREAKPOINT`/SIGTRAP.

## 2. Prepare the Filza source

Place the unmodified app bundle at:

```text
build-jailed/FilzaOrig/Payload/Filza.app
```

`repack.sh` copies it to `build-jailed/Build/Filza.app`, rewrites the bundle identifier and display name, copies the dylib into `Frameworks`, signs everything, and installs.

> The original bundle identifier `com.tigisoftware.Filza` cannot be registered to a personal development team; the repack uses `com.ahmedm.filza27`. Update both `repack.sh` and the provisioning profile if you use a different ID.

## 3. Provisioning profile and signing

`build-jailed/repack.sh` currently contains the local paths for:

- the development identity (`$IDENTITY`),
- the provisioning profile (`$PROFILE`),
- the device ID (`$DEVICE`).

Set them to your own values before running. The script:

1. embeds the profile as `embedded.mobileprovision`;
2. extracts its entitlements into `/tmp/f27ent.plist`;
3. signs every Mach-O inside the bundle with the development identity;
4. signs the bundle itself with the entitlements;
5. verifies the signature with `codesign --verify --deep --strict`.

The share extension (`PlugIns/`) is removed to keep the signing step simple; it is not needed for file browsing.

## 4. Install and launch

```bash
cd build-jailed
./repack.sh

xcrun devicectl device process launch \
  --device <DEVICE_ID> \
  --terminate-existing --console \
  com.ahmedm.filza27
```

The console shows the escape log:

```text
[Filza-27] iOS 27.2.1 detected
[Filza-27] applying hotd0g/blobswap sandbox escape
[Filza-27] escape finished: 3/3 core roots writable
[Filza-27] sandbox escape applied (3 roots), Filza has /var access
```

`App terminated due to signal 14` at the end of a console session is the `perl alarm` timeout ending `devicectl`, not an app crash.

## Layout after a successful build

```text
Filza.app/
├── Filza                                  re-signed main binary
├── Frameworks/
│   └── FilzaApplySandboxExt.dylib         Filza-27 component
├── embedded.mobileprovision
└── …                                      original Filza resources
```

## Troubleshooting the build

- **`declaration of 'DIR' must be imported from module 'Darwin.POSIX.dirent'`** — `#import <dirent.h>` is required in `Filza27Escape.m`.
- **App crashes at launch with EXC_BREAKPOINT / SIGTRAP** — verify the Theos flags `-fobjc-arc` and `-Wno-error=arc-performSelector-leaks` are present in the Makefile.
- **Install fails with an entitlement or profile error** — the bundle ID in `Info.plist` must match the profile's application identifier exactly.
- **No device found by `ideviceinstaller`/`ideviceinfo`** — expected on iOS 27; use `xcrun devicectl` only.
