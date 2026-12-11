<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 |                                                                         |
 | This program is free software; you can redistribute it and/or           |
 | modify it under the terms of the GNU General Public License             |
 | as published by the Free Software Foundation; either version 2          |
 | of the License, or (at your option) any later version.                  |
 |                                                                         |
 | This program is distributed in the hope that it will be useful,         |
 | but WITHOUT ANY WARRANTY; without even the implied warranty of          |
 | MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the           |
 | GNU General Public License for more details.                            |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDTool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
 | This code is designed, written, and maintained by the Cacti Group. See  |
 | about.php and/or the AUTHORS file for specific developer information.   |
 +-------------------------------------------------------------------------+
 | http://www.cacti.net/                                                   |
 +-------------------------------------------------------------------------+
*/

use phpseclib4\Crypt\Rijndael;
use phpseclib4\Crypt\RSA;

/**
 * Starts an RRDtool pipe-mode process and returns its process handle and stdio pipes.
 *
 * @param array<string, mixed> $rrdp_config
 *
 * @return array{0: resource, 1: array<int, resource>}|false
 */
function rrdtool_pipe_init($rrdp_config) {
	$fds = [
		0 => ['pipe', 'r'],				// stdin
		1 => ['pipe', 'w'],				// stdout
		2 => ['file', '/dev/null', 'a']	// stderr
	];
	$process = @proc_open([$rrdp_config['path_rrdtool'], '-', $rrdp_config['path_rra']], $fds, $pipes);

	if ($process === false) {
		return false;
	} else {
		// make stdin/stdout/stderr non-blocking
		stream_set_blocking($pipes[0], 0);
		stream_set_blocking($pipes[1], 0);

		return [$process, $pipes];
	}
}

/**
 * Terminates a previously opened RRDtool pipe-mode process.
 *
 * @param resource $process
 *
 * @return void
 */
function rrdtool_pipe_close($process) {
	proc_close($process);
}

/**
 * Writes a command to an open RRDtool pipe and streams the (optionally compressed,
 * encrypted) response back over the client socket in chunks as it arrives.
 *
 * @param string                $command
 * @param array<int, resource>  $pipes
 * @param resource|\Socket|false $socket
 * @param string                $client_public_key
 * @param bool                  $compression
 * @param bool                  $silent_mode
 * @param string                $terminator
 *
 * @return bool|string|null
 */
function rrdtool_pipe_execute($command, $pipes, $socket, $client_public_key, $compression, $silent_mode = false, $terminator = "_EOT_\r\n") {
	$timeout = max(1, (int) ini_get('default_socket_timeout'));
	$length  = strlen($command);
	$except  = null;

	for ($offset = 0; $offset < $length; $offset += $written) {
		$read  = null;
		$write = [$pipes[0]];

		if (stream_select($read, $write, $except, $timeout) !== 1) {
			return null;
		}

		$written = fwrite($pipes[0], substr($command, $offset, 8192));

		if ($written === false || $written === 0) {
			return null;
		}
	}

	$buffer          = '';
	$first_packet    = true;
	$max_buffer_size = $compression ? 655360 : 65536;
	$write           = null;

	while (true) {
		$read = [$pipes[1]];

		if (stream_select($read, $write, $except, $timeout) !== 1) {
			return null;
		}

		$stdout = fread($pipes[1], 8192);

		if ($stdout === false || $stdout === '') {
			return null;
		}

		$buffer .= $stdout;
		// PNG ends immediately before the timings, without a separating newline.
		$boundary = $first_packet ? '(?:^|(?<=\n))' : '(?<=\n)';
		$terminal = str_ends_with($buffer, "\n") && preg_match(
			'~(?:' . $boundary . '(OK u:[\d.]+ s:[\d.]+ r:[\d.]+|ERROR:[^\r\n]*)|(?<=IEND\xaeB\x60\x82)(OK u:[\d.]+ s:[\d.]+ r:[\d.]+))\r?\n\z~D',
			$buffer, $status, PREG_OFFSET_CAPTURE
		);

		if ($terminal) {
			$success = str_starts_with($status[0][0], 'OK');
			$packet  = rtrim($buffer, "\r\n");

			if (isset($status[2]) && $socket !== false) {
				// Cacti expects the status on its own line in the decrypted frame.
				$packet = substr_replace($packet, "\n", $status[2][1], 0);
			}
		} elseif (strlen($buffer) > $max_buffer_size && ($socket !== false || $silent_mode)) {
			// Keep the final line boundary and any fragmented status for the next read.
			$split = strrpos($buffer, "\n");

			if ($split === false || $split === 0) {
				if (str_starts_with(ltrim($buffer, "\n"), 'ERROR:')) {
					continue;
				}

				$split = strlen($buffer) - 128;
			} else {
				$split = min($split, strlen($buffer) - 128);
			}

			$packet       = substr($buffer, 0, $split);
			$buffer       = substr($buffer, $split);
			$first_packet = false;
		} else {
			continue;
		}

		if (!$silent_mode && $socket !== false) {
			$payload = $compression ? gzencode($packet, 1) : $packet;
			$frame   = $payload !== false ? encrypt($payload, $client_public_key) : false;

			if ($frame === false || rrdp_socket_write_all($socket, $frame . ($terminal ? $terminator : "_EOP_\r\n")) === false) {
				return null;
			}
		}

		if ($socket !== false || $silent_mode) {
			__logging(LOGGING_LOCATION_BUFFERED, ($silent_mode ? 'Silent response' : 'Response') . ' (' . strlen($packet) . ' bytes): ' . ($terminal ? ($success ? RRD_OK : RRD_ERROR) : 'continued'), 'IPC', SEVERITY_LEVEL_DEBUG);
		}

		if ($terminal) {
			if ($success && !$silent_mode && $socket === false) {
				return $packet;
			}

			return $success;
		}
	}
}

/**
 * Encrypts $output for the holder of $rsa_key: a random AES-256-CBC session key
 * encrypts the payload, and that session key is itself RSA-encrypted and prepended.
 *
 * @param string $output
 * @param string $rsa_key
 *
 * @return string|false
 */
function encrypt($output, $rsa_key) {
	global $encryption;

	if (!$encryption) {
		return $output;
	}

	try {
		$public  = RSA::loadPublicKey($rsa_key);

		if (!$public instanceof phpseclib4\Crypt\RSA\PublicKey) {
			return false;
		}

		$aes     = new Rijndael('cbc');
		$aes_key = random_bytes(32);

		$aes->setKey($aes_key);
		$aes->setIV(str_repeat("\0", 16));
		$ciphertext     = base64_encode($aes->encrypt($output));
		$aes_key        = base64_encode($public->encrypt($aes_key));
		$aes_key_length = str_pad(dechex(strlen($aes_key)), 3, '0', STR_PAD_LEFT);

		return $aes_key_length . $aes_key . $ciphertext;
	} catch (Throwable $e) {
		return false;
	}
}

/**
 * Reverses encrypt(): RSA-decrypts the embedded AES session key with this proxy's
 * private key, then AES-256-CBC decrypts the remaining ciphertext.
 *
 * @param string $input
 *
 * @return string|false
 */
function decrypt($input) {
	global $rrdp_config, $encryption;

	if (!$encryption) {
		return $input;
	}

	if (strlen($input) < 4 || !ctype_xdigit(substr($input, 0, 3))) {
		return false;
	}

	$aes_key_length = hexdec(substr($input, 0, 3));

	if ($aes_key_length < 1 || strlen($input) <= 3 + $aes_key_length) {
		return false;
	}

	$aes_key    = base64_decode(substr($input, 3, $aes_key_length), true);
	$ciphertext = base64_decode(substr($input, 3 + $aes_key_length), true);

	if ($aes_key === false || $aes_key === '' || $ciphertext === false) {
		return false;
	}

	try {
		$private = RSA::loadPrivateKey($rrdp_config['encryption']['private_key']);

		if (!$private instanceof phpseclib4\Crypt\RSA\PrivateKey) {
			return false;
		}

		$aes     = new Rijndael('cbc');
		$aes_key = $private->decrypt($aes_key);

		if (!is_string($aes_key) || $aes_key === '') {
			return false;
		}

		// phpseclib 2 truncated oversized Rijndael keys to 256 bits.
		if (strlen($aes_key) > 32) {
			$aes_key = substr($aes_key, 0, 32);
		}

		$aes->setKey($aes_key);
		$aes->setIV(str_repeat("\0", 16));

		return $aes->decrypt($ciphertext);
	} catch (Throwable $e) {
		return false;
	}
}

/**
 * Determines whether a path is absolute (POSIX-rooted, UNC/backslash-rooted, or
 * Windows drive-letter-rooted).
 *
 * @param string $path
 *
 * @return bool
 */
function rrdp_path_is_absolute($path) {
	return str_starts_with($path, '/') || str_starts_with($path, '\\') || preg_match('/^[A-Za-z]:[\\\\\/]/', $path) === 1;
}

/**
 * Resolves a client-supplied path against the configured RRA root, rejecting it
 * if it would escape that root.
 *
 * @param string $path
 * @param bool   $must_exist
 *
 * @return string|false
 */
function rrdp_resolve_rra_path($path, $must_exist = true) {
	global $rrdp_config;

	return rrdp_resolve_path_within($rrdp_config['path_rra'], $path, $must_exist);
}

/**
 * Resolves $path relative to $base_path and confirms the result (or, for paths that
 * don't need to exist yet, its nearest existing ancestor) stays within $base_path,
 * rejecting traversal, absolute paths, null bytes, and symlink escapes.
 *
 * @param string $base_path
 * @param mixed  $path
 * @param bool   $must_exist
 *
 * @return string|false
 */
function rrdp_resolve_path_within($base_path, $path, $must_exist = true) {
	if (!is_string($path) || $path === '' || str_contains($path, "\0") || rrdp_path_is_absolute($path)) {
		return false;
	}

	$segments = preg_split('~[\\\\/]+~', $path, -1, PREG_SPLIT_NO_EMPTY);

	if ($segments === false || in_array('..', $segments, true)) {
		return false;
	}

	$base = realpath($base_path);

	if ($base === false) {
		return false;
	}

	if ($must_exist) {
		$resolved = realpath($base . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $segments));

		return $resolved !== false && rrdp_path_is_within($resolved, $base) ? $resolved : false;
	}

	// Walk the path one segment at a time (instead of only checking the nearest
	// existing ancestor) so that a symlink anywhere along a not-yet-fully-existing
	// path is resolved and confined, even if the symlink itself is dangling.
	$walked = $base;

	for ($i = 0; $i < count($segments); $i++) {
		$next = $walked . DIRECTORY_SEPARATOR . $segments[$i];

		if (is_link($next)) {
			$resolved_link = realpath($next);

			if ($resolved_link === false || !rrdp_path_is_within($resolved_link, $base)) {
				return false;
			}

			$walked = $resolved_link;

			continue;
		}

		if (!file_exists($next)) {
			// the remaining segments are the not-yet-created portion of the path
			return $walked . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, array_slice($segments, $i));
		}

		$walked = $next;
	}

	// the full path already exists; confirm its canonical form is still confined
	$resolved = realpath($walked);

	return $resolved !== false && rrdp_path_is_within($resolved, $base) ? $resolved : false;
}

/**
 * Checks whether a canonical path is equal to, or nested under, a canonical base path.
 *
 * @param string $path
 * @param string $base
 *
 * @return bool
 */
function rrdp_path_is_within($path, $base) {
	return $path === $base || str_starts_with($path, $base . DIRECTORY_SEPARATOR);
}

/**
 * Detects RRDtool command arguments that attempt path traversal, absolute paths, or
 * embedded command framing (via null bytes/newlines) so such commands can be rejected.
 * This is a lexical, framing-level check only: it does not resolve operands against
 * the filesystem, so it cannot by itself catch a symlink placed inside the RRA root
 * that points outside it. Callers must also pass the command through
 * rrdp_resolve_command_paths() before dispatching it to RRDtool.
 *
 * @param string $command
 *
 * @return bool
 */
function rrdp_command_has_unsafe_path($command) {
	return rrdp_command_has_unsafe_framing($command)
		|| preg_match('~(^|[[:space:]=:,\\\\/])\.\.([\\\\/]|$)~', $command)        === 1
		|| preg_match('~(^|[[:space:]=:,])(?:/|\\\\|[A-Za-z]:[\\\\/])~', $command) === 1;
}

/**
 * Detects null bytes or line breaks that would frame a second command on the RRDtool pipe.
 *
 * @param string $command
 *
 * @return bool
 */
function rrdp_command_has_unsafe_framing($command) {
	return str_contains($command, "\0")
		|| str_contains($command, "\r")
		|| str_contains($command, "\n");
}

/**
 * Decode Cacti's quoted arguments without invoking a shell.
 *
 * @param string $input
 *
 * @return list<string>|false
 */
function rrdp_command_arguments($input) {
	if (strpbrk($input, "\0\r\n") !== false) {
		return false;
	}

	$args   = [];
	$value  = '';
	$quote  = '';
	$active = false;
	$length = strlen($input);

	for ($i = 0; $i < $length; $i++) {
		$c = $input[$i];

		if ($quote !== '') {
			if ($c === $quote) {
				$quote = '';
			} else {
				$value .= $c;
			}
		} elseif ($c === ' ' || $c === "\t") {
			if ($active) {
				$args[] = $value;
				$value  = '';
				$active = false;
			}
		} else {
			$active = true;

			if ($c === "'" || $c === '"') {
				$quote = $c;
			} elseif ($c === '\\' && ($input[$i + 1] ?? '') === "'") {
				// escapeshellarg() joins single-quoted segments around an apostrophe.
				$value .= $input[++$i];
			} else {
				$value .= $c;
			}
		}
	}

	if ($active) {
		$args[] = $value;
	}

	return $quote === '' ? $args : false;
}

/**
 * Quote one decoded operand for RRDtool's stdin argument parser.
 *
 * @param string $value
 *
 * @return string
 */
function rrdp_pipe_argument($value) {
	if ($value !== '' && strpbrk($value, " \t'\"") === false) {
		return $value;
	}

	return "'" . str_replace("'", "'\"'\"'", $value) . "'";
}

/**
 * Resolves every RRD file path operand referenced by an RRDtool command (the
 * leading bare file argument(s), e.g. for update/fetch/dump/restore, and any
 * DEF:/SDEF: clauses used by graph/graphv/xport) against the RRA root, and
 * rewrites the command to use the canonical resolved paths. This closes the gap
 * left by rrdp_command_has_unsafe_path(): resolving through realpath() follows
 * (and thereby confines) symlinks instead of only rejecting lexical traversal.
 *
 * @param string $cmd
 * @param string $cmd_options
 *
 * @return string|false
 */
function rrdp_resolve_command_paths($cmd, $cmd_options) {
	static $leading_file_operands = [
		'create'      => [false],
		'update'      => [true],
		'updatev'     => [true],
		'dump'        => [true, false],
		'restore'     => [true, false],
		'last'        => [true],
		'lastupdate'  => [true],
		'first'       => [true],
		'info'        => [true],
		'fetch'       => [true],
		'tune'        => [true],
		'resize'      => [true],
		'graph'       => [false],
		'graphv'      => [false],
		'flushcached' => [true],
	];

	// file types each command may write, keyed by operand position
	static $graph_outputs   = ['png', 'svg', 'eps', 'pdf', 'json', 'jsontime', 'csv', 'tsv', 'ssv', 'xml', 'xmlenum'];
	static $output_operands = [
		'create'  => [0 => ['rrd']],
		'restore' => [1 => ['rrd']],
		'dump'    => [1 => ['xml']],
	];

	// dump and restore write an operand after the first one, so any option that could consume a value
	// (including getopt abbreviations such as --hea) would shift it; only these exact flags are accepted.
	// The dump header value is consumed separately when it is a separate token.
	static $command_flags = [
		'restore' => '/^(?:-[fr]+|--force-overwrite|--range-check)$/',
		'dump'    => '/^(?:-n+|-n*h\S*|--no-header|--header(?:=\S+)?)$/',
	];

	$tokens = rrdp_command_arguments($cmd_options);

	if ($tokens === false) {
		return false;
	}

	$must_exist_list = $leading_file_operands[$cmd] ?? [];
	$operand_index    = 0;
	$skip_value       = false;
	$options_ended    = false;
	$graph_command    = in_array($cmd, ['graph', 'graphv', 'xport'], true);
	$expect_text      = false;

	// display text in graph commands (titles, labels, legends, comments) may name a path such as a
	// mount point; RRDtool only prints it, so it is exempt from the path check below
	static $graph_text_options  = ['--title', '-t', '--vertical-label', '-v', '--watermark', '-W', '--right-axis-label'];
	static $graph_text_attached = '/^--(?:title|vertical-label|watermark|right-axis-label)=/';
	static $graph_text_elements = '/^(?:COMMENT|GPRINT|PRINT|LINE[0-9.]*|AREA|STACK|TICK|HRULE|VRULE|TEXTALIGN|XPORT):/';

	foreach ($tokens as $index => $token) {
		// a value consumed by a text option (--title <text>) is only display text: RRDtool does not
		// parse it as an option or operand, so neither does the proxy
		if ($expect_text) {
			$expect_text = false;

			if (rrdp_command_has_unsafe_framing($token)) {
				return false;
			}

			continue;
		}

		$text_token = false;

		// the output file of graph and graphv is never display text
		if ($graph_command && ($cmd === 'xport' || $operand_index > 0)) {
			if (preg_match($graph_text_attached, $token) === 1 || preg_match($graph_text_elements, $token) === 1) {
				$text_token = true;
			} elseif ($cmd !== 'xport' && in_array($token, $graph_text_options, true)) {
				$expect_text = true;
			}
		}

		if ($text_token ? rrdp_command_has_unsafe_framing($token) : rrdp_command_has_unsafe_path($token)) {
			return false;
		}

		// the value of a separately-written option (dump --header none) is not a file operand
		if ($skip_value) {
			$skip_value = false;

			continue;
		}

		// the proxy chooses the RRDcached connection; clients may not point RRDtool at another daemon.
		// Checked on every token, because "--" may itself be an option value (--title --), and older
		// getopt-based RRDtool builds accept abbreviated long options (--da=host). Short flags can be
		// bundled (-sd host), so every letter of a short-option token is checked.
		$daemon_flag = $cmd === 'tune' ? 'D' : 'd';

		if ((preg_match('/^--([A-Za-z-]+)(?:=|$)/', $token, $long_option) === 1 && str_starts_with('daemon', $long_option[1]))
			|| (preg_match('/^-([A-Za-z]+)/', $token, $short_flags) === 1 && str_contains($short_flags[1], $daemon_flag))) {
			return false;
		}

		if (!$options_ended) {
			// RRDtool treats every token after "--" as an operand
			if ($token === '--') {
				$options_ended = true;

				continue;
			}

			// dump's header option takes a value, alone or at the end of a flag bundle (-nh none)
			if ($cmd === 'dump' && ($token === '--header' || preg_match('/^-n*h$/', $token) === 1)) {
				$skip_value = true;

				continue;
			}

			if (isset($command_flags[$cmd]) && str_starts_with($token, '-') && $token !== '-' && preg_match($command_flags[$cmd], $token) !== 1) {
				return false;
			}
		}

		// graph and graphv write their first operand; "-" means stdout
		if ($operand_index === 0 && $token === '-' && in_array($cmd, ['graph', 'graphv'], true)) {
			$operand_index++;

			continue;
		}

		// options before the first file operand could consume a value and shift which token RRDtool
		// treats as the file (graph --title decoy.png evil.php), so only value-less flags are accepted there
		if (!$options_ended && $operand_index === 0 && count($must_exist_list) > 0 && str_starts_with($token, '-')) {
			if (!isset($command_flags[$cmd]) || preg_match($command_flags[$cmd], $token) !== 1) {
				return false;
			}

			continue;
		}

		// data definitions follow the output operand (xport has none), even after "--"
		if ($graph_command && ($cmd === 'xport' || $operand_index > 0)) {
			if (preg_match('/^((?:DEF|SDEF):[^=]+=)([^:]+)(:.*)$/i', $token, $matches) === 1) {
				if (preg_match('/:daemon=/i', $matches[3]) === 1) {
					return false;
				}

				$resolved = rrdp_resolve_rra_path($matches[2]);

				if ($resolved === false) {
					return false;
				}

				$tokens[$index] = $matches[1] . $resolved . $matches[3];

				continue;
			}

			if (preg_match('/^(?:CDEF|VDEF):/i', $token) === 1) {
				continue;
			}
		}

		if (!$options_ended && str_starts_with($token, '-')) {
			continue;
		}

		if ($operand_index < count($must_exist_list)) {
			$allowed_types = in_array($cmd, ['graph', 'graphv'], true) && $operand_index === 0
				? $graph_outputs
				: ($output_operands[$cmd][$operand_index] ?? null);

			if ($allowed_types !== null && !in_array(strtolower(pathinfo($token, PATHINFO_EXTENSION)), $allowed_types, true)) {
				return false;
			}

			$resolved = rrdp_resolve_rra_path($token, $must_exist_list[$operand_index]);

			if ($resolved === false) {
				return false;
			}

			// check the resolved target too, so an in-root symlink cannot alias a disallowed file type
			if ($allowed_types !== null && !in_array(strtolower(pathinfo($resolved, PATHINFO_EXTENSION)), $allowed_types, true)) {
				return false;
			}

			$tokens[$index] = $resolved;
			$operand_index++;
		}
	}

	return implode(' ', array_map('rrdp_pipe_argument', $tokens));
}

/**
 * Parses and whitelists removespikes CLI options from a client request, resolving
 * the RRD file argument against the RRA root and rejecting anything unrecognized,
 * malformed, or containing more than one RRD file argument.
 *
 * @param string $input
 *
 * @return array<int, string>|false
 */
function rrdp_parse_removespikes_options($input) {
	$options     = str_getcsv($input, ' ', '"', '\\');
	$result      = [];
	$has_rrdfile = false;

	foreach ($options as $option) {
		if ($option === '') {
			continue;
		}

		if (in_array($option, ['--backup', '--html', '--debug', '-d', '--dryrun', '-D'], true)) {
			$result[] = $option;

			continue;
		}

		if (preg_match('/^(?:-M|--method)=(?:stddev|variance)$/', $option)
			|| preg_match('/^(?:-A|--avgnan)=(?:avg|nan)$/', $option)
			|| preg_match('/^(?:-S|--stddev|-P|--percent|-N|--number|-n|-O|--outliers)=[0-9]+(?:\.[0-9]+)?$/', $option)) {
			$result[] = $option;

			continue;
		}

		if (preg_match('/^(?:-R|--rrdfile)=(.+)$/', $option, $matches)) {
			if ($has_rrdfile) {
				return false;
			}

			$path = rrdp_resolve_rra_path($matches[1]);

			if ($path === false || !str_ends_with(strtolower($path), '.rrd')) {
				return false;
			}

			$result[]    = $option[1] === 'R' ? '-R=' . $path : '--rrdfile=' . $path;
			$has_rrdfile = true;

			continue;
		}

		return false;
	}

	return $has_rrdfile ? $result : false;
}

/**
 * Runs an argv-style child process (no shell interpolation) and captures its
 * combined stdout/stderr and exit status.
 *
 * @param array<int, string>        $command
 * @param array<string, string>|null $environment
 *
 * @return array{status: int, stdout: string, stderr: string}|false
 */
function rrdp_run_process($command, $environment = null) {
	$descriptors = [
		1 => ['pipe', 'w'],
		2 => ['redirect', 1],
	];
	$process = proc_open($command, $descriptors, $pipes, null, $environment);

	if (!is_resource($process)) {
		return false;
	}

	$stdout = stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	$status = proc_close($process);

	return ['status' => $status, 'stdout' => $stdout, 'stderr' => ''];
}

/**
 * Atomically writes $contents to $path (via a temp file in the same directory,
 * chmod'd before the rename) so the file never appears with the wrong permissions.
 *
 * @param string $path
 * @param string $contents
 * @param int    $mode
 *
 * @return int|false
 */
function rrdp_write_secure_file($path, $contents, $mode = 0600) {
	$directory = dirname($path);
	$temporary = tempnam($directory, '.rrdp-');

	if ($temporary === false) {
		return false;
	}

	@chmod($temporary, $mode);
	$written = file_put_contents($temporary, $contents, LOCK_EX);

	if ($written !== strlen($contents) || !@rename($temporary, $path)) {
		@unlink($temporary);

		return false;
	}

	@chmod($path, $mode);

	return $written;
}

/**
 * Publish the new client list in memory after replacing the startup file.
 *
 * @param string                $path
 * @param array<string, string> $current
 * @param array<string, string> $updated
 *
 * @return bool
 */
function rrdp_save_client_registry($path, &$current, $updated) {
	$contents = '<?php $rrdp_remote_clients = ' . var_export($updated, true) . ';';

	if (rrdp_write_secure_file($path, $contents) === false) {
		return false;
	}

	$current = $updated;

	return true;
}

/**
 * Validates that a public/private key pair actually match (by comparing
 * fingerprints) and then atomically writes both files, restoring the previous
 * private key if the public key write fails partway through.
 *
 * @param string $public_path
 * @param string $public_key
 * @param string $private_path
 * @param string $private_key
 *
 * @return bool
 */
function rrdp_write_key_pair($public_path, $public_key, $private_path, $private_key) {
	try {
		$public_fingerprint  = RSA::loadPublicKey($public_key)->getFingerprint('sha256');
		$private_fingerprint = RSA::loadPrivateKey($private_key)->getPublicKey()->getFingerprint('sha256');
	} catch (Throwable $e) {
		return false;
	}

	if (!hash_equals($public_fingerprint, $private_fingerprint)) {
		return false;
	}

	$public_temporary  = tempnam(dirname($public_path), '.rrdp-public-');
	$private_temporary = tempnam(dirname($private_path), '.rrdp-private-');

	if ($public_temporary === false || $private_temporary === false) {
		if ($public_temporary !== false) {
			@unlink($public_temporary);
		}

		if ($private_temporary !== false) {
			@unlink($private_temporary);
		}

		return false;
	}

	@chmod($public_temporary, 0644);
	@chmod($private_temporary, 0600);

	if (file_put_contents($public_temporary, $public_key, LOCK_EX)   === false
		|| file_put_contents($private_temporary, $private_key, LOCK_EX) === false) {
		@unlink($public_temporary);
		@unlink($private_temporary);

		return false;
	}

	$previous_private = file_exists($private_path) ? file_get_contents($private_path) : false;

	if (!@rename($private_temporary, $private_path)) {
		@unlink($public_temporary);
		@unlink($private_temporary);

		return false;
	}

	if (!@rename($public_temporary, $public_path)) {
		@unlink($public_temporary);

		if ($previous_private === false) {
			@unlink($private_path);
		} else {
			rrdp_write_secure_file($private_path, $previous_private, 0600);
		}

		return false;
	}

	@chmod($public_path, 0644);
	@chmod($private_path, 0600);

	return true;
}

/**
 * Writes $output to a socket in a loop, retrying until every byte has been sent
 * (socket_write() may perform a short write).
 *
 * @param resource|\Socket $socket
 * @param string           $output
 *
 * @return int|false
 */
function rrdp_socket_write_all($socket, $output) {
	$length  = strlen($output);
	$written = 0;

	while ($written < $length) {
		$result = @socket_write($socket, substr($output, $written), $length - $written);

		if ($result === false || $result === 0) {
			return false;
		}

		$written += $result;
	}

	return $written;
}

/**
 * Reports filesystem usage for $path in MiB, formatted as "size:N used:N avail:N".
 *
 * @param string $path
 *
 * @return string
 */
function rrdp_disk_status($path) {
	$total = @disk_total_space($path);
	$free  = @disk_free_space($path);

	if ($total === false || $free === false) {
		return 'size:0 used:0 avail:0';
	}

	$size  = intdiv((int) $total, 1048576);
	$avail = intdiv((int) $free, 1048576);

	return 'size:' . $size . ' used:' . ($size - $avail) . ' avail:' . $avail;
}

/**
 * Replaces control characters (including CR, LF and ESC) with \xHH escapes so
 * client-supplied text cannot split IPC frames or inject terminal sequences.
 *
 * @param string $msg
 *
 * @return string
 */
function rrdp_escape_control_chars($msg) {
	return preg_replace_callback('/[\x00-\x1f\x7f]/', static fn ($m) => sprintf('\\x%02x', ord($m[0])), (string) $msg);
}

/**
 * Forwards a log message to the parent process over the IPC socket if it meets
 * the configured severity/category thresholds for its logging location.
 *
 * @param int    $location
 * @param string $msg
 * @param string $category
 * @param int    $severity
 *
 * @return void
 */
function __logging($location, $msg, $category, $severity) {
	global $rrdp_config, $ipc_socket_parent, $ipc_global_resource_id, $c_pid;

	if (($location === LOGGING_LOCATION_BUFFERED && $rrdp_config['logging_severity_buffered'] && $severity <= $rrdp_config['logging_severity_buffered'])
		|| ($location === LOGGING_LOCATION_SNMP && $rrdp_config['logging_severity_snmp'] && $severity <= $rrdp_config['logging_severity_snmp'])
		|| ($rrdp_config['logging_severity_console'] && $severity <= $rrdp_config['logging_severity_console'] && ($rrdp_config['logging_category_console'] == 'all' || stripos($rrdp_config['logging_category_console'], $category) !== false))) {
		@socket_write($ipc_socket_parent, serialize(['type' => 'debug', 'status' => 'debugging', 'debug' => ['msg' => '#' . $ipc_global_resource_id . ' [' . $c_pid . '] ' . rrdp_escape_control_chars($msg), 'category' => $category, 'severity' => $severity, 'location' => $location ] ]) . "\r\n");
		usleep(10000);
	}
}

/**
 * Null/false-safe wrapper around sizeof().
 *
 * @param mixed $array
 *
 * @return int
 */
function __sizeof($array) {
	return ($array === false || !is_array($array)) ? 0 : sizeof($array);
}

/**
 * Null/false-safe wrapper around count().
 *
 * @param mixed $array
 *
 * @return int
 */
function __count($array) {
	return ($array === false || !is_array($array)) ? 0 : count($array);
}

/**
 * Custom error handler: logs PHP user-level errors/warnings/notices via __logging()
 * and terminates the process on E_USER_ERROR.
 *
 * @param int    $code
 * @param string $text
 * @param string $file
 * @param int    $line
 *
 * @return bool|null
 */
function __errorHandler($code, $text, $file, $line) {
	if (!($code & error_reporting())) {
		return null;
	}

	switch ($code) {
		case E_USER_ERROR:
			__logging(LOGGING_LOCATION_BUFFERED, "ERROR [$code] $text, file: $file ,line: $line", 'SYS', SEVERITY_LEVEL_ERROR);
			exit(1);

			break;
		case E_USER_WARNING:
			__logging(LOGGING_LOCATION_BUFFERED, "WARNING [$code] $text", 'SYS', SEVERITY_LEVEL_WARNING);

			break;
		case E_USER_NOTICE:
			__logging(LOGGING_LOCATION_BUFFERED, "NOTICE [$code] $text", 'SYS', SEVERITY_LEVEL_NOTIFICATION);

			break;
		default:
			__logging(LOGGING_LOCATION_BUFFERED, "UNKNOWN ERROR TYPE [$code] $text, file: $file ,line: $line", 'SYS', SEVERITY_LEVEL_EMERGENCY);

			break;
	}

	return true;
}

// signal handler for master, slave and client processes
/**
 * Exits cleanly on SIGTERM; ignores SIGUSR1/SIGHUP and any other signal.
 *
 * @param int $signo
 *
 * @return void
 */
function __sig_handler($signo) {
	switch ($signo) {
		case SIGTERM:
			exit;

			break;
		case SIGUSR1:
		case SIGHUP:
			break;
		default:
	}
}

/**
 * Checks (via `ps`) whether another rrdtool-proxy.php process is already running.
 *
 * @return bool
 */
function is_rrdtool_proxy_running() {
	exec('ps -ef | grep -v grep | grep -E "php .*rrdtool-proxy.php"', $output);

	return (__sizeof($output) >= 2) ? false : true;
}

/**
 * Checks (via `ps`) whether an rrdcached process is already running, unless
 * $force is set.
 *
 * @return bool
 */
function is_rrdcached_running() {
	global $force;

	exec('ps -ef | grep -v grep | grep -v "sh -c" | grep rrdcached', $output);

	return (__sizeof($output) >= 2 && !$force) ? false : true;
}
