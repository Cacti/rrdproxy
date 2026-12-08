# rrdproxy AI Coding Agent Instructions

RRDtool Proxy Server (rrdp) is a standalone PHP daemon that lets Cacti offload RRDtool
file access to a remote host, with RSA + fresh-session-AES encrypted client traffic. See
[README.md](README.md) for the full feature/protocol overview before making
security-sensitive changes.

## Architecture

- `rrdtool-proxy.php` — main daemon entrypoint: forks the master process, sets up admin
  (CLI), client, and replication sockets, and contains most `rrdp_cmd__*` (admin CLI) and
  `rrdp_system__*` (internal plumbing) functions.
- `lib/functions.php` — shared helpers used by every process: `encrypt()`/`decrypt()`
  (RSA+AES wire protocol), path-confinement helpers (`rrdp_resolve_rra_path`,
  `rrdp_command_has_unsafe_path`), atomic file/key-pair writers, logging.
- `lib/client.php` — per-client child process (`interact()`), forked once per connection.
- `lib/__master__.php` and `lib/replicator.php` — near-duplicate implementations of the
  cluster peer / multi-server-replication (MSR) roles (master listens only; replicator also
  dials out to peers). Keep changes to peer-auth/fingerprint logic in sync between the two.
- `lib/wizard.php` — interactive first-run/reconfiguration setup wizard.
- `cli/removespikes.php` — standalone RRD spike-removal tool, also invoked as a child
  process by the client handler.
- `include/global.php` — constants, severity levels, and CLI help-tree config arrays.

## Build, Lint, and Test

- Install deps: `composer install` (add `--ignore-platform-req=ext-pcntl
  --ignore-platform-req=ext-posix` on Windows dev machines — those extensions are Unix-only
  and only present on the Linux production target).
- `composer run lint` — phplint.
- `composer run phpstan` — `phpstan analyse --level 6` (may need
  `php -d memory_limit=-1` locally; do not lower the configured level to silence findings).
- `composer run phpcsfixer` — dry-run diff; `composer run phpcsfixit` to apply.
- Tests are a plain assertion script, not PHPUnit: `php tests/run.php` (expects
  `OK (<n> checks)`; failures print to STDERR and exit 1).
  - A handful of checks (file permission bits, `AF_UNIX` `socket_create_pair`, path
    separators) are known to fail on Windows but pass on Linux — don't "fix" those unless
    asked; verify by reasoning about the platform difference, not by relaxing the assertion.

## Conventions

- Indent with tabs. Every PHP file starts with the standard Cacti Group GPL header
  comment block (`Copyright (C) 2004-<year> The Cacti Group ...`); `include/global.php`
  computes the display copyright dynamically via `date('Y')`, but the header comments
  themselves are static and need bumping only when explicitly asked.
- Every function has a PHPDoc block: one-line (or short) description, blank `*` line,
  `@param` list, blank `*` line, `@return`. Function signatures are intentionally left
  untyped in code — types live in PHPDoc only, and PHPStan is the source of truth for
  catching mismatches. Don't add native param/return type hints unless asked.
- Encryption uses `phpseclib4\Crypt\*` (namespace root `phpseclib4`, not `phpseclib3`).
  Notable v4 gotchas: there is no `Random` class (use `random_bytes()`); `Rijndael`/AES
  requires an explicit `setIV()` and validates key length strictly (16/20/24/28/32 bytes);
  load keys via `RSA::loadPublicKey()`/`loadPrivateKey()` (or `PublicKeyLoader`) and always
  pass `'md5'` to `getFingerprint()` — the wire protocol and existing client/proxy configs
  store md5 fingerprints, and v4's default changed to sha256.
- New feature/security/behavior changes should get an entry in `CHANGELOG.md` under
  `[Unreleased]`, prefixed `feature:`, `issue:`, or `security:`.

### JavaScript

- **Scope:** These rules apply to new JavaScript and to the code you are editing. Existing Cacti JavaScript, such as core's shared card library and the plugin dashboard scripts, still uses native DOM APIs heavily. Do not rewrite existing code only to comply. Vendored and third-party libraries are exempt and must not be modified. This includes the libraries bundled with Cacti core (jQuery, jQuery UI, and the other third-party files under `include/js/`).
- In new or edited code, use jQuery for DOM selection and manipulation, and always reference it through the `$` alias, for example `$('#id')`, `$('.class').addClass('active')`, and `$(document).on('click', '.selector', handler)`.
- In new or edited code, do not use native DOM APIs to select or manipulate elements (`document.getElementById()`, `document.querySelector()`/`querySelectorAll()`, `getElementsByClassName()`, `innerHTML`, `classList`, `element.style`, `addEventListener()`, and similar), and do not write the long-form `jQuery(...)` in place of `$`.
- **Untrusted data:** Insert untrusted or user-supplied plain text with `.text()`, and set form control values with `.val()`. Pass untrusted values to `.attr()` only for fixed, inert attributes such as `title`, `alt`, or `aria-label`, with one exception: an untrusted URL may be assigned to `href` on an `<a>` element or `src` on an `<img>` element, but only after it is validated against an allowed scheme (for example `https:` or `http:`, never `javascript:` or `data:`) and, where appropriate, an allowed origin. Never put untrusted values in event-handler attributes (`onclick`, `onerror`, and the other `on*` attributes), `style`, or `srcdoc`, because the browser interprets those values as code. Keep the URLs of scripts, stylesheets, iframes, objects, and form `action` targets under application control. Never build them from untrusted input, because an allowed `https:` scheme does not make the fetched content safe. Use `.html()` only with markup that was already escaped server-side by Cacti's helpers (for example `html_escape()`). `$(el).html(userData)` is the same XSS sink as `innerHTML`.
- **jQuery version:** Use the jQuery bundled with Cacti core. Do not add, vendor, or load from a CDN another copy of jQuery or jQuery UI. Cacti `develop` ships jQuery 4.x and Cacti 1.2.x ships jQuery 3.x, so write code that runs on both. Avoid the APIs removed in jQuery 4, such as `$.trim()`, `$.isArray()`, `$.isFunction()`, `$.isNumeric()`, `$.type()`, `$.parseJSON()`, and `$.now()`. Use native equivalents instead, such as `String.prototype.trim()`, `Array.isArray()`, `typeof`, `JSON.parse()`, and `Date.now()`.

## Repo Hygiene

- `.gitignore` starts with a bare `.git*` line (to ignore stray `.git-*` scratch files),
  which also silently matches `.gitattributes` and the `.github/` directory itself unless
  negated. The negations (`!.github/`, `!.gitattributes`) are already present immediately
  below it — if you ever touch `.gitignore`, keep those negation lines, otherwise new
  `.github/**` files (workflows, PR templates) or `.gitattributes`
  edits will silently fail to `git add` with no error.
- `.gitattributes` is `* text=auto eol=lf` — this repo standardizes on LF line endings.
- `main` and `develop` have diverged (as of 2026-09, `main` predates the `.gitattributes`/
  gitignore-negation fix and the phpseclib 3→4 migration) — confirm which branch you're
  actually on/branching from before assuming a fix already landed everywhere; don't assume
  parity between the two.

