# Filza-27

A modified version of Filza Jailed that works with the new sandbox escape on **iOS 27.x**. It gives Filza read/write access to the mobile-owned paths of `/private/var`. No jailbreak and no root access.

## About

- Works on iOS 27.x through the hotd0g / blobswap sandbox escape.
- Read/write: app containers, App Groups, Media and Library.
- Root-owned paths stay blocked.
- Based on Filza Jailed by 34306.

## Build

```bash
export THEOS=/opt/theos
make clean && make -j4
```

See `docs/BUILD.md` in the repository root for the full build and install steps.

## Credit

Thanks to **Simon Münch (lostfnm)** for hotd0g — [X](https://x.com/lost_fnm) · [GitHub](https://github.com/lostfnm/)

Thanks to **rooootdev** for blobswap — [X](https://x.com/rooootdev) · [GitHub](https://github.com/rooootdev)

Thanks to **[34306/FilzaJailedDS](https://github.com/34306/FilzaJailedDS)**.

## License

GPL-3.0 — see the repository `LICENSE`.
