# Credits

Filza-27 is a modified version of Filza Jailed that works with the new sandbox escape on iOS 27.x. It would not exist without the work of the following people.

## Sandbox escape

| Component | Author | X / Twitter | GitHub |
|---|---|---|---|
| **hotd0g** — forged File Provider bookmark, `siriactionsd` `-resolveBookmarkData:` bug, LocalStorage `fid=` route, PhotosFileProvider traversal | **Simon Münch (lostfnm)** | [x.com/lost_fnm](https://x.com/lost_fnm) | [github.com/lostfnm](https://github.com/lostfnm/) |
| **blobswap** — compact `fp:/<blob>/com.apple.mobileslideshow.PhotosFileProvider//..` variant of the same primitive | **rooootdev** | [x.com/rooootdev](https://x.com/rooootdev) | [github.com/rooootdev](https://github.com/rooootdev) |

`Filza27Tweak/Hotd0gShim.m` and `Hotd0gShim.h` are adapted from hotd0g (GPL-3.0). The original copyright header and GPL notice are preserved in both files.

## FilzaJailedDS

| Component | Author | Source |
|---|---|---|
| Jailed Filza project, root-helper bypass, zip/unzip hooks, Apps Manager fixes | **34306** | [github.com/34306/FilzaJailedDS](https://github.com/34306/FilzaJailedDS) |

`Filza27Tweak/Tweak.m` is based on that project.

## Licensing

hotd0g, blobswap and FilzaJailedDS are distributed under the GNU General Public License v3. This repository is therefore licensed under GPL-3.0 as well — see [LICENSE](LICENSE). Each vendored file keeps its upstream copyright header.
