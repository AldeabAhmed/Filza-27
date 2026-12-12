# Filza-27

A modified version of Filza Jailed that works with the new sandbox escape on **iOS 27.x**. It gives Filza read/write access to the mobile-owned paths of `/private/var` — no jailbreak and no root access.

## About

- Works on iOS 27.x through the hotd0g / blobswap sandbox escape.
- Read/write: app containers, App Groups, Media and Library.
- Root-owned paths stay blocked.
- Based on Filza Jailed by 34306.

## Build

Requires Theos and an Apple Development signing identity.

```bash
export THEOS=/opt/theos
cd Filza27Tweak && make -j4
cd ../build-jailed && ./repack.sh
```

`repack.sh` signs the app and installs it with `xcrun devicectl`.

## Credit

Thanks to **Simon Münch (lostfnm)** for the hotd0g sandbox escape — [X](https://x.com/lost_fnm) · [GitHub](https://github.com/lostfnm/)

Thanks to **rooootdev** for blobswap — [X](https://x.com/rooootdev) · [GitHub](https://github.com/rooootdev)

Thanks to **[34306/FilzaJailedDS](https://github.com/34306/FilzaJailedDS)**.

## License

GNU General Public License v3 — see [LICENSE](LICENSE).
