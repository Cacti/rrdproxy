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

$rrdtool     = rrdp_run_process(['rrdtool', '--version']);
$has_rrdtool = $rrdtool !== false && $rrdtool['status'] === 0;
$quoted_file = "switch's uplink.rrd";

if ($has_rrdtool) {
	$created = rrdp_run_process(['rrdtool', 'create', $rra_root . '/' . $quoted_file, 'DS:temp:GAUGE:120:U:U', 'RRA:AVERAGE:0.5:1:18000']);
	check($created !== false && $created['status'] === 0, 'Create the RRD used by the authenticated client');
}
touch($rra_root . '/' . $quoted_file, 0);
$operand = escapeshellarg('./' . $quoted_file);
check(rrdp_command_arguments($operand) === ['./' . $quoted_file], 'Cacti quoting must decode to a single filename');
check(rrdp_command_arguments("'unfinished") === false, 'Unbalanced quotes must fail');
check(rrdp_resolve_command_paths('info', $operand) === rrdp_pipe_argument($canonical_rra_root . '/' . $quoted_file), 'RRDtool must receive one resolved operand');

// A pipe child checks the entire command before returning separate chunks on stdout.
$payload = str_repeat('12345 ', 48000);
$child   = <<<'CHILD'
$input = fgets(STDIN);
print hash('sha256', $input) . "\nlegend has OK u and ERROR inside\n";
fflush(STDOUT);
usleep(20000);
print 'OK u:0.01 ';
fflush(STDOUT);
usleep(20000);
print "s:0.00 r:0.01\n";
fgets(STDIN);
print "ERROR: no such data source\n";
CHILD;
$proc = proc_open([PHP_BINARY, '-r', $child], [0 => ['pipe', 'r'], 1 => ['pipe', 'w']], $pipes);
stream_set_blocking($pipes[0], false);
stream_set_blocking($pipes[1], false);

try {
	$response = rrdtool_pipe_execute($payload . "\n", $pipes, false, '', false);
	check($response === hash('sha256', $payload . "\n") . "\nlegend has OK u and ERROR inside\nOK u:0.01 s:0.00 r:0.01", 'Deliver the entire command and return the complete response');
	check(rrdtool_pipe_execute("next\n", $pipes, false, '', false) === false, 'A second command must receive its own error');
} finally {
	fclose($pipes[0]);
	fclose($pipes[1]);
	proc_close($proc);
}

// The child waits for EOF without answering. The worker must return within its read timeout.
$old_timeout = ini_set('default_socket_timeout', '1');
$proc        = proc_open([PHP_BINARY, '-r', 'stream_get_contents(STDIN);'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w']], $pipes);
stream_set_blocking($pipes[0], false);
stream_set_blocking($pipes[1], false);

try {
	check(rrdtool_pipe_execute("info sample.rrd\n", $pipes, false, '', false) === null, 'An idle RRDtool pipe must return a transport failure');
} finally {
	fclose($pipes[0]);
	fclose($pipes[1]);
	proc_close($proc);
	ini_set('default_socket_timeout', $old_timeout);
}

$daemon = $test_root . '/daemon';
mkdir($daemon . '/include', 0700, true);
mkdir($daemon . '/run');
copy(dirname(__DIR__) . '/rrdtool-proxy.php', $daemon . '/rrdtool-proxy.php');
copy(dirname(__DIR__) . '/include/global.php', $daemon . '/include/global.php');
symlink(realpath(dirname(__DIR__) . '/vendor'), $daemon . '/vendor');
symlink(dirname(__DIR__) . '/lib', $daemon . '/lib');

$start = static function () use ($daemon) {
	// The daemon inherits stdout, so give it a regular file instead of a parent pipe.
	$proc = proc_open([PHP_BINARY, $daemon . '/rrdtool-proxy.php', '-s', '--force'], [
		0 => ['file', '/dev/null', 'r'],
		1 => ['file', $daemon . '/output', 'a'],
		2 => ['redirect', 1],
	], $pipes);

	return proc_close($proc);
};
check($start() !== 0, 'A missing configuration must fail service startup');

$admin_port     = stream_socket_server('tcp://127.0.0.1:0');
$client_port    = stream_socket_server('tcp://127.0.0.1:0');
$admin_address  = stream_socket_get_name($admin_port, false);
$client_address = stream_socket_get_name($client_port, false);
$config         = [
	'version'                   => RRDP_VERSION, 'name' => 'fixture', 'ip_version' => 4, 'address_4' => '127.0.0.1',
	'port_admin'                => (int) explode(':', $admin_address)[1], 'port_client' => (int) explode(':', $client_address)[1],
	'path_rra'                  => $rra_root, 'path_rrdtool' => 'rrdtool', 'path_rrdcached' => '', 'max_admin_cnn' => 2, 'remote_cnn_timeout' => 10,
	'logging_severity_buffered' => 0, 'logging_severity_snmp' => 0, 'logging_severity_console' => 0,
	'logging_severity_terminal' => 0, 'logging_category_terminal' => 'all', 'logging_category_console' => 'all',
	'enable_password'           => password_hash('Fixture123', PASSWORD_DEFAULT),
	'admin_socket'              => $daemon . '/run/admin.sock',
];
file_put_contents($daemon . '/include/config', '<?php $rrdp_config = ' . var_export($config, true) . ';');
$peers = '<?php $rrdp_remote_proxies = ["127.0.0.2" => ["port" => 40302]];';
file_put_contents($daemon . '/include/proxies', $peers);
file_put_contents($daemon . '/include/clients', '<?php $rrdp_remote_clients = ' . var_export(['127.0.0.1' => $private->getPublicKey()->getFingerprint('md5')], true) . ';');
check($start() !== 0, 'A listener bind failure after fork must reach the launcher');
fclose($admin_port);
fclose($client_port);

// A directory at the PID-file path reliably fails even when the tests run as root.
$pid_file = $daemon . '/run/rrdtool-proxy.pid';
mkdir($pid_file);
check($start() !== 0, 'A failed PID-file write must prevent readiness');
rmdir($pid_file);

if ($start() !== 0 || !is_file($pid_file)) {
	throw new RuntimeException('Daemon failed to start: ' . file_get_contents($daemon . '/output'));
}

$pid = (int) file_get_contents($pid_file);

if ($pid <= 1) {
	throw new RuntimeException('Invalid PID in test fixture');
}

try {
	$output = file_get_contents($daemon . '/output');
	check(str_contains($output, 'Administration:') && str_contains($output, 'Clients:') && !str_contains($output, 'Replication:'), 'Report only the active listeners');
	$admin = stream_socket_client('tcp://' . $admin_address);
	stream_set_timeout($admin, 5);
	$prompt = ANSI_RESET . ' ';
	stream_get_line($admin, 65536, 'fixture>' . $prompt);
	fwrite($admin, "show variables\r\n");
	$reply = (string) stream_get_line($admin, 65536, 'fixture>' . $prompt);
	check(str_contains($reply, 'Unrecognized argument') && !str_contains($reply, 'enable_password'), 'An unprivileged session must not read the running configuration');
	fwrite($admin, "enable wrong\r\n");
	$reply = (string) stream_get_line($admin, 65536, 'fixture>' . $prompt);
	check(str_contains($reply, 'Invalid privileged mode password'), 'A wrong enable password must be refused');
	fwrite($admin, "enable Fixture123\r\n");
	stream_get_line($admin, 65536, 'fixture#' . $prompt);
	fwrite($admin, "set cluster update 127.0.0.2\r\n");
	$reply = stream_get_line($admin, 65536, $prompt);
	check(str_contains((string) $reply, 'unavailable') && file_get_contents($daemon . '/include/proxies') === $peers, 'A disabled peer update must explain the result and preserve the configuration');

	$client = stream_socket_client('tcp://' . $client_address);
	stream_set_timeout($client, 5);
	$end = "_EOT_\r\n";
	fwrite($client, $private->getPublicKey() . $end);
	$proxy_key = stream_get_line($client, 16384, $end);

	if ($proxy_key !== file_get_contents($daemon . '/include/public.key')) {
		throw new RuntimeException('Proxy handshake failed');
	}

	$request = static function ($command) use ($client, $proxy_key, $end) {
		fwrite($client, encrypt($command, $proxy_key) . $end);
		$raw = stream_get_line($client, 1048576, $end);

		if ($raw === false) {
			throw new RuntimeException('Proxy closed before the response terminator');
		}
		$output = '';

		foreach (explode("_EOP_\r\n", $raw) as $packet) {
			$decoded = decrypt($packet);

			if ($decoded === false) {
				throw new RuntimeException('Invalid response frame');
			}
			$output .= str_starts_with($decoded, "\x1f\x8b") ? gzdecode($decoded) : $decoded;
		}

		return $output;
	};
	check($request('mkdir empty') === RRD_OK, 'Create a directory through the client');
	check($request('mkdir empty/child') === RRD_OK, 'Create a nested directory');
	check($request('rmdir empty') === RRD_ERROR, 'Refuse a nonempty directory');
	check($request('rmdir empty/child') === RRD_OK, 'Remove the nested directory');
	check($request('rmdir empty') === RRD_OK && !is_dir($rra_root . '/empty'), 'Remove an empty directory');
	check($request('rmdir empty') === RRD_ERROR, 'A missing directory must return an error');
	check($request(gzencode('version')) === RRDP_VERSION_FULL . "\r\n" . RRD_OK, 'The next compressed request must still receive its own reply');
	check($request("file_exists $operand") === RRD_OK, 'A Cacti-quoted existing file must be found');
	check($request("filemtime $operand") === "0\r\n" . RRD_OK, 'Timestamp zero must be preserved');
	check($request("filemtime 'missing.rrd'") === RRD_ERROR, 'A missing timestamp must return an error');

	if ($has_rrdtool) {
		$created = $request('create roundtrip.rrd --start 1700000040 --step 60 DS:value:GAUGE:120:U:U RRA:AVERAGE:0.5:1:10');
		check(str_starts_with($created, 'OK u:'), 'Create an RRD through the client connection');
		$updated = $request('update roundtrip.rrd 1700000100:42');
		check(str_starts_with($updated, 'OK u:'), 'Write a sample through the client connection');
		$last = $request('lastupdate roundtrip.rrd');
		check(preg_match('/^1700000100:\s+42\s*$/m', $last) === 1, 'Read back the timestamp and value written through the proxy');

		check(str_contains($request("info $operand"), 'ds[temp].type'), 'Quoted info must reach the real RRDtool process');
		$dump = rrdp_run_process(['rrdtool', 'dump', $rra_root . '/' . $quoted_file]);
		check(strlen($dump['stdout']) > 655360 && str_starts_with($request("dump $operand"), $dump['stdout'] . 'OK u:'), 'Reassemble a multi-packet XML dump byte for byte');
		$graph = $request('graph - HRULE:1#ff0000');
		check(str_starts_with($graph, "\x89PNG") && str_contains($graph, "IEND\xaeB\x60\x82\nOK u:"), 'Preserve PNG bytes and put the protocol status on its own line');
		check(str_starts_with($request("graph - '--title=Used space - /var' 'COMMENT:Filesystem /' HRULE:1#ff0000"), "\x89PNG"), 'Render a graph whose title and comment name mount points');
	}

	$flood = stream_socket_client('tcp://' . $client_address);
	stream_set_timeout($flood, 5);
	fwrite($flood, str_repeat('A', RRDP_MAX_KEY_SIZE + 4096));
	check(str_contains((string) stream_get_contents($flood), 'Request too large'), 'An oversized frame must be refused before its delimiter arrives');
	fclose($flood);

	$idle = stream_socket_client('tcp://' . $client_address);
	stream_set_timeout($idle, 5);
	fwrite($idle, $private->getPublicKey() . $end);
	check(stream_get_line($idle, 16384, $end) === $proxy_key, 'Authenticate the idle client');
	fwrite($idle, encrypt('setcnn timeout 1', $proxy_key) . $end);
	check(str_contains(decrypt(stream_get_line($idle, 16384, $end)), 'Timeout 1s'), 'Set a shorter idle timeout');
	fwrite($idle, 'partial');
	$timeout = stream_get_line($idle, 16384, $end);
	check($timeout !== false && decrypt($timeout) === RRD_ERROR . 'Timeout', 'A partial request must respect the negotiated timeout');
	fclose($idle);

	posix_kill($pid, SIGTERM);
	$notice = stream_get_contents($admin);
	check(str_contains((string) $notice, 'SIGTERM received') && feof($admin), 'SIGTERM must drain the worker and close the admin connection');
	fclose($admin);
	fclose($client);
} finally {
	if (posix_kill($pid, 0)) {
		posix_kill($pid, SIGTERM);
	}
}
