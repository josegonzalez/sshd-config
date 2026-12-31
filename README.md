# sshd-config

A tool for manipulating and linting an `sshd_config` file

## requirements

golang 1.27+

## building

```shell
make build
```

## testing

```shell
make test
```

The `lint` output for each config in `internal/lint/testdata/findings` is compared with the `golden.txt` beside it. After an intended change to the output, rewrite them with:

```shell
go test ./internal/lint -update
```

## usage

```
Usage: sshd-config <command> [<key>] [<value>] [--filename=<filename>] [--distro=<distro>] [--root=<dir>] [--strict]
       sshd-config -h | --help
       sshd-config -v | --version

Options:
  -h --help              Show this screen.
  -v --version           Show version.
  --filename=<filename>  The sshd-config to modify [default: /etc/ssh/sshd_config]
  --distro=<distro>      Release to lint against: ubuntu-22.04, debian-12, ubuntu-24.04, debian-13, ubuntu-26.04, any.
                         Detected from /etc/os-release when not given.
  --root=<dir>           Directory that absolute Include paths are resolved
                         under, for linting a config tree from another host.
                         A broken include symlink is then a warning, which
                         fails lint only with --strict.
  --strict               Make lint exit non-zero on warnings too.

Commands:
   add        Add a value to a key
   get        Get a key's values
   help       Print this help output
   lint       Lint a config against the distro's sshd and best practices
   set        Set a value on a key
   unset      Unset all instances of a key
```

### editing

`get`, `set`, `add` and `unset` work on the global section of the file, the part before the first `Match` block. Keywords are matched without regard to case, as sshd does.

- `get` prints every global value of a key, in file order. sshd uses the first one for most keywords.
- `set` rewrites the first global occurrence of a key in place and removes later global occurrences. A key that is not set yet is added at the end of the global section, before the first `Match` block.
- `add` adds a value after the last global occurrence of a key, or at the end of the global section.
- `unset` removes every global occurrence of a key.

Comments, blank lines, ordering, indentation and `Match` blocks are kept as they are. The file is replaced atomically, keeping its permissions and ownership.

Files pulled in with `Include` are not edited. On Debian and Ubuntu the stock config includes `/etc/ssh/sshd_config.d/*.conf` before anything else, and sshd uses the first value it sees, so a value set in a drop-in there wins over one set in the main file. `lint` reports this.

### linting

`lint` checks a config against the sshd of one release, following `Include` directives the way sshd does. The release is taken from `--distro`, or detected from `/etc/os-release`. With `--distro=any`, or when the release can't be detected, anything accepted by one of the supported releases is accepted.

| Release | OpenSSH |
|---|---|
| `ubuntu-22.04` | 8.9p1 |
| `debian-12` | 9.2p1 |
| `ubuntu-24.04` | 9.6p1 |
| `debian-13` | 10.0p1 |
| `ubuntu-26.04` | 10.2p1 |

The keyword and value rules come from each release's patched `openssh` source package and from `ssh -Q` run against its `openssh-server` package, and have been checked against `sshd -t` on each release.

Errors are things the release's sshd would refuse, or would misread:

- Unknown keywords, and keywords the release doesn't have yet (for example `RequiredRSASize` on Ubuntu 22.04, or `PerSourcePenalties` before Debian 13)
- Invalid values: wrong flag values, numbers, times (`30s`, `1h30m`), `MaxStartups` specs, environment names, authentication methods and so on
- Algorithms the release doesn't support in `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `HostbasedAcceptedAlgorithms`, `CASignatureAlgorithms` and `GSSAPIKexAlgorithms`, including `+` and `^` lists and wildcards. A `-` list is only checked for `GSSAPIKexAlgorithms`, since sshd doesn't check the names in a `-` list for the others.
- Keywords that are not allowed inside a `Match` block, and `Match` criteria the release doesn't support
- A repeated `Subsystem` name on releases that refuse it, unbalanced quotes and missing arguments
- `Include` problems: an include cycle (reported once at the `Include` that closes it), include files that can't be read, including broken symlinks (a warning with `--root`, since the link may be valid on the target host), and more than 1,000 include matches in one run, after which further includes are not followed

Warnings are things sshd accepts:

- Deprecated or ignored keywords such as `Protocol` and `UsePrivilegeSeparation`, keywords compiled out of the Debian and Ubuntu packages, and old keyword names such as `ChallengeResponseAuthentication`
- A keyword set again after sshd has already taken its first value, including across included files
- Values that don't follow best practice
- Include targets that are not regular files, such as FIFOs or devices, which are not read

Best practices follow the [ssh-audit](https://www.ssh-audit.com/hardening_guides.html) hardening guides and built-in server policies for each release, and are checked against the value sshd will use in the global section and in each `Match` block:

- `AuthenticationMethods publickey`, `HostbasedAuthentication no`, `IgnoreRhosts yes`, `KbdInteractiveAuthentication no`, `PasswordAuthentication no`, `PermitEmptyPasswords no`, `PermitRootLogin no`, `PubkeyAuthentication yes` and `StrictModes yes`
- `HostKey` only `/etc/ssh/ssh_host_ed25519_key` and `/etc/ssh/ssh_host_rsa_key`
- `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `HostbasedAcceptedAlgorithms`, `CASignatureAlgorithms` and `GSSAPIKexAlgorithms` only from the release's recommended list. On Debian 13 and Ubuntu 26.04 that means post-quantum key exchange only.
- `RequiredRSASize` of at least 3072, where the release supports it

Each finding is printed to stderr as `file:line: severity: message`. `lint` exits non-zero when there are errors, or with `--strict` when there are any findings.
