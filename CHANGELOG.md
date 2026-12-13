## ChangeLog

## [Unreleased]

* issue: Keep client workers responsive to parent messages and negotiated timeouts, and reply to directory removal requests.

--- 1.2.32 ---

* security: Confine RRDtool and filesystem operations to the configured RRA root and reject path traversal, absolute paths and embedded command framing
* security: Remove shell interpolation from RRDtool and removespikes execution in favor of argv-based process invocation
* security: Bound encrypted and compressed request frames and fail closed on malformed or oversized input
* security: Use constant-time hash_equals() comparisons for RSA public-key fingerprint verification
* security: Make RSA key writes atomic, validate that the key pair matches and enforce 0600 permissions on private key files
* security: Encrypt the "request too large" error response for authenticated clients instead of returning it in plaintext
* security: Refuse a client frame that exceeds the size limit before its delimiter arrives, so a sender cannot exhaust the worker's memory
* security: Limit unprivileged admin console sessions to show status, threads and version, hide the enable password hash from show variables, and stream live log output only to privileged sessions
* security: Refuse privileged mode when no enable password is configured and close an admin session after three failed enable attempts
* security: Reject the RRDtool --daemon and -d options and DEF daemon= overrides, and limit create, restore, dump and graph to writing .rrd, .xml or image and data files
* security: Escape control characters in client-supplied log text so it cannot split IPC messages or inject terminal sequences, and decode IPC messages without object support
* security: Write the configuration, peer, client and MSR files with owner-only permissions and stop echoing the enable password in the wizard
* security: Give removespikes backups in the temp directory unpredictable, owner-only names
* security: Start RRDcached from an argument list and read disk usage without invoking a shell
* security: Cap the client connection timeout at one hour instead of allowing clients to disable it
* security: Add sandboxing directives to the sample systemd unit
* security: Pin the CI Docker images by digest and keep them updated with Dependabot
* issue#6: Trim transaction strings so a request with stray blanks is not misinterpreted
* issue#18: Fix partial socket writes, RRDtool pipe startup failures, admin disconnect cleanup and IPv6 admin binding
* issue#23: Exclude the PHP CS Fixer cache from version control
* issue#25: Preserve quoted Cacti filenames and report failed timestamp lookups to clients
* issue#25: Complete nonblocking RRDtool writes and wait for the final response before reusing a pipe
* issue#25: Report startup failures to the launcher and drain client workers on SIGTERM
* issue#25: Hide the inactive replication listener and reject peer updates while replication is unavailable
* issue#27: Run the end-to-end runtime suite on PHP 8.2 and 8.6 and a full lockfile Composer audit on pull requests and pushes to develop, and schedule weekly Composer updates
* issue#28: Refresh the locked Composer dependencies and remove the unused pear/net_dns2 requirement
* issue#30: Save the client list atomically before publishing it to the running daemon, so a failed save reports an error and keeps the previous list active
* issue: Accept graph titles, labels, watermarks, legends and comments that name a path, such as a disk-space graph for /var, while still confining output files, DEF data sources and option file paths to the RRA root; text options are recognised in their attached --option=value form
* issue: Fix the RSA fingerprint validation regex in the wizard and admin console that rejected valid fingerprints
* issue: Fix the replicator and MSR peer authentication calling phpseclib 1.x/2.x-only methods (loadKey(), loadPulicKey(), getPublicKeyFingerprint()) that fataled at runtime
* issue: Pass the full child-process environment to removespikes instead of the subset populated in $_ENV
* issue: Add the missing space in the RRDTOOL_PIPE_UNAVAILABLE error frame so it matches other error responses
* issue: Check the symlink() return value in the test fixtures instead of risking a false positive when symlinks are unavailable
* feature: Require PHP 8.2 or later
* feature: Replace the manually vendored phpseclib 1.x/2.x copy with the Composer-managed phpseclib 4 package
* feature: Create RRA subdirectories recursively with 0700 permissions to support Cacti's structured RRA paths

--- 1.2.17 ---

* feature: Support PHP 8

--- 1.0 ---

* feature: Initial release
