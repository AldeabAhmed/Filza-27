# Security policy

## Supported use

Filza-27 is intended for authorized security research on devices the researcher owns or is explicitly permitted to test. It grants file access inside a sideloaded app process; it is not a jailbreak, a root tool, or a general-purpose post-exploitation framework.

## Reporting a vulnerability

If you find a security issue in this repository (for example, an unsafe path handling bug in the tweak itself), please report it privately through GitHub Security Advisories rather than opening a public issue. Include:

- affected file/function,
- impact and reproduction steps,
- suggested fix, if any.

Please do not report vulnerabilities in the upstream projects here — contact their authors directly (see [CREDITS.md](CREDITS.md)).

## Scope notes

- Bugs in Filza itself belong to TIGI Software.
- Bugs in hotd0g/blobswap belong to their respective authors.
- This project does not claim to patch or bypass Apple security mechanisms outside the documented sandbox escape.
