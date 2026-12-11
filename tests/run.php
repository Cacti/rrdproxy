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

require dirname(__DIR__) . '/vendor/autoload.php';
require dirname(__DIR__) . '/include/global.php';
require dirname(__DIR__) . '/lib/functions.php';

$failures = [];
$checks   = 0;

/**
 * Records a single test assertion: increments the running check count and, if
 * $condition is falsy, appends $message to the list of failures.
 *
 * @param mixed  $condition
 * @param string $message
 *
 * @return void
 */
function check($condition, $message) {
	global $checks, $failures;

	$checks++;

	if (!$condition) {
		$failures[] = $message;
	}
}

$test_root = sys_get_temp_dir() . '/rrdproxy-tests-' . bin2hex(random_bytes(8));
$rra_root  = $test_root . '/rra';
$outside   = $test_root . '/outside';
mkdir($rra_root, 0700, true);
mkdir($outside, 0700, true);
file_put_contents($rra_root . '/sample.rrd', 'rrd');
file_put_contents($rra_root . '/sample.xml', '<rrd/>');
file_put_contents($outside . '/outside.rrd', 'outside');
$symlink_created = @symlink($outside, $rra_root . '/escape');

if (!$symlink_created) {
	fwrite(STDERR, 'SKIP: symlink() is not available in this environment; skipping the symlink escape check.' . PHP_EOL);
}

$rrdp_config        = ['path_rra' => $rra_root];
$canonical_rra_root = realpath($rra_root);

check(rrdp_resolve_rra_path('sample.rrd') === realpath($rra_root . '/sample.rrd'), 'A valid RRA path should resolve');
check(rrdp_resolve_rra_path('nested/new', false) === $canonical_rra_root . '/nested/new', 'A future path beneath the RRA root should resolve');
check(rrdp_resolve_rra_path('../outside/outside.rrd') === false, 'Parent traversal must be rejected');
check(rrdp_resolve_rra_path($outside . '/outside.rrd') === false, 'Absolute paths must be rejected');

if ($symlink_created) {
	check(rrdp_resolve_rra_path('escape/outside.rrd') === false, 'Symlink escapes must be rejected');
} else {
	fwrite(STDERR, 'SKIP: Symlink escapes must be rejected (no symlink() support)' . PHP_EOL);
}

check(rrdp_command_has_unsafe_path("update foo.rrd\ncreate escaped.rrd"), 'Embedded commands must be rejected');
check(rrdp_command_has_unsafe_path('update ../outside.rrd'), 'RRDtool traversal must be rejected');
check(rrdp_command_has_unsafe_path('graph graph.png DEF:x=../outside.rrd:value:AVERAGE'), 'RRDtool option traversal must be rejected');
check(rrdp_command_has_unsafe_path('update /tmp/outside.rrd'), 'Absolute RRDtool paths must be rejected');
check(rrdp_command_has_unsafe_path('graph graph.png --font TITLE:12:/tmp/font.ttf'), 'Embedded absolute RRDtool paths must be rejected');

check(is_string(rrdp_resolve_command_paths('graph', "- '--title=Used space - /var' HRULE:1#ff0000")), 'A graph title may name a mount point');
check(is_string(rrdp_resolve_command_paths('graph', "- '--watermark=Host /var' '--right-axis-label=Used /var' '--vertical-label=On /' HRULE:1#ff0000")), 'Attached watermark and axis labels may name a path');
check(rrdp_resolve_command_paths('graph', "- --title 'Used space - /var' HRULE:1#ff0000") === false, 'A separately written text value is parsed conservatively');
check(is_string(rrdp_resolve_command_paths('graph', "- DEF:a=sample.rrd:temp:AVERAGE 'LINE1:a#ff0000:Used on /home' 'COMMENT:Filesystem /'")), 'Graph legends and comments may name a path');
check(is_string(rrdp_resolve_command_paths('xport', "DEF:a=sample.rrd:temp:AVERAGE 'XPORT:a:Used on /var'")), 'An xport legend may name a path');
check(rrdp_resolve_command_paths('graph', '- DEF:a=/etc/outside.rrd:temp:AVERAGE HRULE:1#ff0000') === false, 'A DEF file path is still confined');
check(rrdp_resolve_command_paths('graph', '- --font TITLE:12:/tmp/font.ttf HRULE:1#ff0000') === false, 'A font file path is still rejected');
check(rrdp_resolve_command_paths('graph', "'/tmp/Used on /var.png' HRULE:1#ff0000") === false, 'The graph output file is never treated as text');
check(rrdp_resolve_command_paths('create', 'new.rrd --template /etc/outside.rrd DS:v:GAUGE:120:U:U RRA:AVERAGE:0.5:1:10') === false, 'A create template path is still confined');
check(rrdp_resolve_command_paths('graph', '- --title --title --font=TITLE:12:/tmp/font.ttf HRULE:1#ff0000') === false, 'A title value must not exempt the next option');
check(rrdp_resolve_command_paths('graph', '- --title -t --font=TITLE:12:/tmp/font.ttf HRULE:1#ff0000') === false, 'A short title option used as a title value must not exempt the next option');
check(rrdp_resolve_command_paths('graphv', '- --title -t --font=TITLE:12:/tmp/font.ttf HRULE:1#ff0000') === false, 'graphv must not exempt an option after a title value');
check(rrdp_resolve_command_paths('graph', '- --imginfo --title DEF:a=/tmp/outside.rrd:temp:AVERAGE LINE1:a#ff0000') === false, 'A text option consumed as another option value must not exempt a DEF');
check(rrdp_resolve_command_paths('graphv', '- --imginfo --title DEF:a=/tmp/outside.rrd:temp:AVERAGE LINE1:a#ff0000') === false, 'graphv must confine a DEF after a consumed text option');

check(rrdp_resolve_command_paths('update', 'sample.rrd --daemon=example.net:42217 N:1') === false, 'Clients must not redirect RRDtool to another RRDcached daemon');
check(rrdp_resolve_command_paths('update', 'sample.rrd -d example.net:42217 N:1') === false, 'The short daemon option must be rejected');
check(rrdp_resolve_command_paths('update', 'sample.rrd -sd example.net:42217 N:1') === false, 'A daemon option bundled with other short flags must be rejected');
check(rrdp_resolve_command_paths('graph', '- -gd example.net:42217 HRULE:1#ff0000') === false, 'A bundled graph daemon option must be rejected');
check(rrdp_resolve_command_paths('tune', 'sample.rrd -D example.net:42217') === false, 'The tune daemon option (-D) must be rejected');
check(rrdp_resolve_command_paths('last', 'sample.rrd --da=127.0.0.1:42217') === false, 'An abbreviated daemon option must be rejected');
check(rrdp_resolve_command_paths('graph', '- --title -- --daemon example.net:42217 HRULE:1#ff0000') === false, 'A daemon option after a "--" option value must be rejected');
check(is_string(rrdp_resolve_command_paths('tune', 'sample.rrd --data-source-type temp:GAUGE')), "tune's --data-source-type is not a daemon option");
check(rrdp_resolve_command_paths('graph', '- DEF:x=sample.rrd:temp:AVERAGE:daemon=example.net LINE1:x#ff0000') === false, 'A DEF daemon override must be rejected');
check(rrdp_resolve_command_paths('tune', 'sample.rrd -d temp:GAUGE') !== false, 'tune keeps -d for the data source type');
check(rrdp_resolve_command_paths('graph', 'evil.php HRULE:1#ff0000') === false, 'Graph output must use an image or data file extension');
check(is_string(rrdp_resolve_command_paths('graph', 'out.png HRULE:1#ff0000')), 'Graph output to a PNG beneath the RRA root is allowed');
check(rrdp_resolve_command_paths('create', 'evil.php DS:v:GAUGE:120:U:U RRA:AVERAGE:0.5:1:10') === false, 'create must only write .rrd files');
check(rrdp_resolve_command_paths('dump', 'sample.rrd evil.php') === false, 'dump must only write .xml files');
check(is_string(rrdp_resolve_command_paths('dump', 'sample.rrd sample.xml')), 'dump to an XML file beneath the RRA root is allowed');
check(is_string(rrdp_resolve_command_paths('dump', 'sample.rrd --header none')), 'A separate dump header value is not an output file');
check(is_string(rrdp_resolve_command_paths('dump', '-h none sample.rrd')), 'A short dump header value before the RRD is not an operand');
check(is_string(rrdp_resolve_command_paths('dump', 'sample.rrd -nh none')), 'A bundled dump header value is not an output file');
check(rrdp_resolve_command_paths('dump', 'sample.rrd --hea decoy.xml evil.php') === false, 'An abbreviated dump header option must be rejected');
check(rrdp_resolve_command_paths('restore', '-f sample.xml --range restored.rrd') === false, 'An abbreviated restore option must be rejected');
check(is_string(rrdp_resolve_command_paths('dump', 'sample.rrd --header=dtd sample.xml')), 'An exact dump header option with an attached value is allowed');
check(rrdp_resolve_command_paths('dump', 'sample.rrd CDEF:evil.php') === false, 'A graph-style token must not bypass the dump output check');
check(rrdp_resolve_command_paths('dump', 'sample.rrd -- -evil.php') === false, 'Operands after -- must be validated');
check(rrdp_resolve_command_paths('graph', 'CDEF:evil.php HRULE:1#ff0000') === false, 'The first graph operand is the output file whatever its shape');
check(is_string(rrdp_resolve_command_paths('graph', '- DEF:x=sample.rrd:temp:AVERAGE CDEF:y=x,2,* LINE1:y#ff0000')), 'Graph data definitions after the output operand are allowed');
check(rrdp_resolve_command_paths('graph', '--title decoy.png evil.php HRULE:1#ff0000') === false, 'A valued option must not shift the graph output operand');
check(rrdp_resolve_command_paths('graphv', '--title decoy.png evil.php HRULE:1#ff0000') === false, 'A valued option must not shift the graphv output operand');
check(rrdp_resolve_command_paths('create', '--template sample.rrd evil.php DS:v:GAUGE:120:U:U RRA:AVERAGE:0.5:1:10') === false, 'A valued option must not shift the create output operand');
check(is_string(rrdp_resolve_command_paths('restore', '-f sample.xml restored.rrd')), "Cacti's restore -f request is allowed");

file_put_contents($rra_root . '/target.php', '<?php');

if (@symlink($rra_root . '/target.php', $rra_root . '/alias.xml')) {
	check(rrdp_resolve_command_paths('dump', 'sample.rrd alias.xml') === false, 'A symlink must not alias a disallowed output file type');
}
check(rrdp_escape_control_chars("a\r\nb\e[31m") === 'a\x0d\x0ab\x1b[31m', 'Log text must not carry raw control characters');

$options = rrdp_parse_removespikes_options('-R=sample.rrd --method=stddev --dryrun');
check(is_array($options) && str_starts_with($options[0], '-R=' . $canonical_rra_root), 'Valid removespikes options should be normalized');
check(rrdp_parse_removespikes_options('-R=sample.rrd ;id') === false, 'Shell metacharacter arguments must be rejected');
check(rrdp_parse_removespikes_options('-R=../outside/outside.rrd') === false, 'removespikes traversal must be rejected');
check(rrdp_parse_removespikes_options('--dryrun') === false, 'removespikes must require exactly one RRD file');
check(rrdp_resolve_path_within($outside, 'future.rrd', false) === realpath($outside) . '/future.rrd', 'Generic containment should resolve safe future paths');
check(rrdp_resolve_path_within($outside, '../rra/sample.rrd', false) === false, 'Generic containment must reject traversal');

$process = rrdp_run_process([PHP_BINARY, '-r', 'echo $argv[1];', ';touch-not-executed']);
check($process !== false && $process['stdout'] === ';touch-not-executed', 'Process arguments must not be interpreted by a shell');

$rsa_class = 'phpseclib4\\Crypt\\RSA';
set_error_handler(static function ($severity, $message) {
	return str_contains($message, 'Unable to write random state');
});
$private = $rsa_class::createKey(2048);
restore_error_handler();
$encryption                               = true;
$rrdp_config['encryption']['private_key'] = (string) $private;
$frame                                    = encrypt('round trip', (string) $private->getPublicKey());
check(is_string($frame) && decrypt($frame) === 'round trip', 'phpseclib 4 encryption must round-trip');
check(decrypt('not-a-frame') === false, 'Malformed encrypted frames must fail closed');

$secret = $test_root . '/private.key';
check(rrdp_write_secure_file($secret, 'secret', 0600) !== false, 'Private key writes should succeed');
check((fileperms($secret) & 0777) === 0600, 'Private keys must use mode 0600');
$registry = $test_root . '/clients';
$clients = [];
$updated = ['127.0.0.1' => 'fixture'];
check(rrdp_save_client_registry($registry, $clients, $updated) && $clients === $updated, 'Publish saved clients in memory');
require $registry;
check($rrdp_remote_clients === $updated, 'Load the saved registry using the daemon startup format');

// A directory at the target path forces replacement to fail even when tests run as root.
check(!rrdp_save_client_registry($rra_root, $clients, []) && $clients === $updated, 'Keep the active client list when replacement fails');
check(rrdp_save_client_registry($registry, $clients, []) && $clients === [], 'Persist removal of the last client');
require $registry;
check($rrdp_remote_clients === [], 'A removed client must stay removed when the registry is reloaded');

$public_path  = $test_root . '/public.key';
$private_path = $test_root . '/pair-private.key';
check(rrdp_write_key_pair($public_path, (string) $private->getPublicKey(), $private_path, (string) $private), 'Validated key pairs should be written together');
check((fileperms($private_path) & 0777) === 0600, 'Key-pair private keys must use mode 0600');
check(!rrdp_write_key_pair($public_path, 'invalid', $private_path, (string) $private), 'Invalid key pairs must fail closed');

$sockets = [];
check(socket_create_pair(AF_UNIX, SOCK_STREAM, 0, $sockets), 'A socket pair should be available');

if (count($sockets) === 2) {
	check(rrdp_socket_write_all($sockets[0], 'complete') === 8, 'Socket writes should report the complete byte count');
	check(socket_read($sockets[1], 8) === 'complete', 'Socket writes should deliver the complete payload');
	socket_close($sockets[0]);
	socket_close($sockets[1]);
}

/**
 * Recursively deletes a file, symlink, or directory tree used by the test
 * fixtures.
 *
 * @param string $path
 *
 * @return void
 */
function remove_test_tree($path) {
	if (is_link($path) || is_file($path)) {
		unlink($path);

		return;
	}

	foreach (scandir($path) as $entry) {
		if ($entry !== '.' && $entry !== '..') {
			remove_test_tree($path . DIRECTORY_SEPARATOR . $entry);
		}
	}

	rmdir($path);
}

try {
	require __DIR__ . '/runtime.php';
} finally {
	remove_test_tree($test_root);
}

if ($failures) {
	fwrite(STDERR, implode(PHP_EOL, $failures) . PHP_EOL);
	exit(1);
}

print "OK ($checks checks)" . PHP_EOL;
