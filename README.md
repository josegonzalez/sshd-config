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
Usage: sshd-config <command> [<key>] [<value>] [--filename=<filename>] [--distro=<distro>] [--root=<dir>] [--strict] [--stdio]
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
  --stdio                Accepted and ignored by lsp, which always uses stdio.

Commands:
   add        Add a value to a key
   get        Get a key's values
   help       Print this help output
   lint       Lint a config against the distro's sshd and best practices
   lsp        Run a language server on stdin and stdout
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

### language server

`sshd-config lsp` runs a language server over stdin and stdout. It takes `--distro` and `--root` like `lint`, and accepts and ignores `--stdio`.

Any editor whose language client can start a command over stdio can use it. The `sshd-config` binary must be on the editor's `PATH`. Configuration for some popular editors is [below](#editor-setup); VS Code needs a generic language server client extension to run it.

An open file named `sshd_config` is an entry point: it is linted from its buffer, with the files it includes, and those included files get findings in the context they are included in (for example inside a `Match` block). Any other open document is linted on its own until an open `sshd_config` includes it. There is no setting that adds entry points for unopened files: open the main `sshd_config` to get findings for the files it includes. Included files that are open are read from their buffers; the rest are read from disk, so a file changed outside the editor is picked up the next time an analysis that reaches it runs (on any open, edit, save or close of a document in it, or a settings change). File watching is not supported.

Besides diagnostics (pushed, or pulled by clients that support it), the server provides completion, hover, definition and declaration, references, document highlights, document and workspace symbols, selection ranges, document links, folding ranges, code actions, formatting, range formatting, on-type formatting, semantic tokens, inlay hints and code lenses. Definition and document links on an `Include` open the files it resolves to whatever their scope, so a client's peek view may show their first lines. Hover on an `Include` lists the resolved file names only. Where a directive is overridden by an earlier one that sshd uses instead, hover, definition, inlay hints and code lenses point to it; clients that show both lenses and inlay hints show that note twice.

Each finding's fixes are offered as quick fixes. `source.fixAll.sshd-config` applies only the safe ones: renaming an old keyword to its current name and deleting lines sshd already ignores. It never changes who can log in, which algorithms are allowed, or which value sshd uses.

Settings come from `initializationOptions` and from `workspace/didChangeConfiguration` or `workspace/configuration` under the `sshd-config` section. A key set by the client overrides the same key from `initializationOptions`; a key the client doesn't set falls back to it.

| Key | Meaning |
|---|---|
| `distro` | Release to lint against. `--distro` wins; an unknown value shows a warning and falls back to detection from `/etc/os-release`, then `any`. |
| `root` | Like `--root`, which wins. A relative path is resolved against the first workspace folder. |
| `baseDir` | Directory for relative `Include` paths in documents that aren't files (such as unsaved untitled buffers); defaults to the first workspace folder. Without either, relative includes in them are not followed. |
| `matchIndent` | 1 to 16 spaces or tabs used to indent `Match` bodies when formatting; unset leaves indentation alone. |

Findings for a file that isn't open are published only when the file is under a workspace folder, the `--root` directory, or the directory of the open `sshd_config` whose analysis reaches it. Settings never widen this. For a file outside that scope, the `Include` that leads to it gets a warning with the number of problems in it instead, without any of its text.

Limits: included files over 1 MiB are not read (open buffers aren't capped), and a run follows at most 1,000 include matches, so one analysis reads at most 1,000 MiB from disk. Analyses run one at a time, so an include on a hung mount (such as a dead NFS path) stalls every analysis until it returns, a workspace folder on a hung mount delays settings changes, and opening or saving a document on a hung mount can stall the whole server.

The server exits on any internal error (a panic) rather than keep serving possibly inconsistent state. Clients that restart servers start it again; in Neovim, run `:edit` on an sshd_config buffer. A panic caused by a document's content repeats until that content changes.

Not supported:

| Feature | Reason |
|---|---|
| File watching (`workspace/didChangeWatchedFiles`) | Included files changed outside the editor are re-read on the next analysis that reaches them. |
| Workspace pull diagnostics (`workspace/diagnostic`) | Unopened files are pushed, and mixing the two would show findings twice. |
| `semanticTokens/full/delta` | Files are small and full tokens are cheap. |
| `textDocument/willSaveWaitUntil` | Format on save is the client's job through formatting. |
| The `*/resolve` requests | Every item is computed in full up front. |
| File operations (`workspace/willRenameFiles` and the rest) | A rename arrives as close plus open, which the server already handles. |
| Work-done progress | Analyses are short and debounced. |
| Path completion | Listing directories can hang on slow mounts and can't be cancelled; document links and definition on `Include` show the resolved files. |
| `notebookDocument/*`, `textDocument/inlineCompletion`, rename, signature help, call and type hierarchy, type definition, implementation, document color, linked editing, inline values, monikers | No meaningful mapping in sshd_config. |

#### Editor setup

##### Neovim

Neovim detects `sshd_config` and `/etc/ssh/sshd_config.d/*.conf` files as the `sshdconfig` filetype. On Neovim 0.11 and later, add this to `init.lua`:

```lua
vim.lsp.config("sshd-config", { cmd = { "sshd-config", "lsp" }, filetypes = { "sshdconfig" } })
vim.lsp.enable("sshd-config")
```

Drop-in files outside `/etc/ssh` (for example in a repository) are not detected; to treat them as sshd_config too:

```lua
vim.filetype.add({ pattern = { [".*/sshd_config%.d/.*%.conf"] = "sshdconfig" } })
```

##### Vim

Vim detects `sshd_config` and `/etc/ssh/sshd_config.d/*.conf` files as the `sshdconfig` filetype. With [vim-lsp](https://github.com/prabirshrestha/vim-lsp):

```vim
if executable('sshd-config')
  au User lsp_setup call lsp#register_server({
    \ 'name': 'sshd-config',
    \ 'cmd': {server_info->['sshd-config', 'lsp']},
    \ 'allowlist': ['sshdconfig'],
    \ })
endif
```

With [yegappan/lsp](https://github.com/yegappan/lsp):

```vim
call LspAddServer([#{name: 'sshd-config', filetype: ['sshdconfig'], path: 'sshd-config', args: ['lsp']}])
```

With [coc.nvim](https://github.com/neoclide/coc.nvim), in `coc-settings.json`:

```json
{
  "languageserver": {
    "sshd-config": {
      "command": "sshd-config",
      "args": ["lsp"],
      "filetypes": ["sshdconfig"]
    }
  }
}
```

##### Emacs

Emacs has no major mode for sshd_config files, so define one first:

```elisp
(define-derived-mode sshd-config-mode prog-mode "sshd-config"
  (setq-local comment-start "# "))
(add-to-list 'auto-mode-alist '("/sshd_config\\'" . sshd-config-mode))
(add-to-list 'auto-mode-alist '("/sshd_config\\.d/[^/]*\\.conf\\'" . sshd-config-mode))
```

With Eglot, which ships with Emacs 29 and later:

```elisp
(with-eval-after-load 'eglot
  (add-to-list 'eglot-server-programs '(sshd-config-mode "sshd-config" "lsp")))
(add-hook 'sshd-config-mode-hook #'eglot-ensure)
```

With [lsp-mode](https://github.com/emacs-lsp/lsp-mode):

```elisp
(with-eval-after-load 'lsp-mode
  (add-to-list 'lsp-language-id-configuration '(sshd-config-mode . "sshdconfig"))
  (lsp-register-client
   (make-lsp-client :new-connection (lsp-stdio-connection '("sshd-config" "lsp"))
                    :activation-fn (lsp-activate-on "sshdconfig")
                    :server-id 'sshd-config)))
(add-hook 'sshd-config-mode-hook #'lsp-deferred)
```

##### Helix

Add this to `~/.config/helix/languages.toml`:

```toml
[language-server.sshd-config]
command = "sshd-config"
args = ["lsp"]

[[language]]
name = "sshdconfig"
scope = "source.sshdconfig"
file-types = [{ glob = "sshd_config" }, { glob = "sshd_config.d/*.conf" }]
comment-token = "#"
language-servers = ["sshd-config"]
```

##### JetBrains IDEs

Install the [LSP4IJ](https://plugins.jetbrains.com/plugin/23257-lsp4ij) plugin. Then, under Languages & Frameworks > Language Servers, add a new server with the command `sshd-config lsp`, and on its Mappings tab add a file name pattern for `sshd_config`.

##### Kate

Copy [`editors/kate/sshd-config.xml`](editors/kate/sshd-config.xml) into the `org.kde.syntax-highlighting/syntax` folder in your data directory (`~/.local/share` on Linux, `~/Library/Application Support` on macOS, `%LOCALAPPDATA%` on Windows) and restart Kate. Then, under Settings > Configure Kate > LSP Client > User Server Settings, add:

```json
{
  "servers": {
    "sshd-config": {
      "command": ["sshd-config", "lsp"],
      "highlightingModeRegex": "^sshd-config$"
    }
  }
}
```

##### Sublime Text

Copy [`editors/sublime-text/sshd-config.sublime-syntax`](editors/sublime-text/sshd-config.sublime-syntax) into your `Packages/User` folder (Preferences > Browse Packages). Install the [LSP](https://packagecontrol.io/packages/LSP) package, then under Preferences > Package Settings > LSP > Settings add:

```json
{
  "clients": {
    "sshd-config": {
      "enabled": true,
      "command": ["sshd-config", "lsp"],
      "selector": "source.sshd-config"
    }
  }
}
```
