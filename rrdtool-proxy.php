#!/usr/bin/php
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

// do NOT run this script through a web browser

use phpseclib4\Crypt\RSA;
use Cacti\RrdProxy\Admin\AdminCommandRouter;
use Cacti\RrdProxy\Admin\PeerCredentialAuthorizer;
use Cacti\RrdProxy\Admin\UnixAdminClient;
use Cacti\RrdProxy\Admin\UnixAdminServer;
use Cacti\RrdProxy\Context\ProxyContext;

if (!isset($_SERVER['argv'][0]) || isset($_SERVER['REQUEST_METHOD']) || isset($_SERVER['REMOTE_ADDR'])) {
	die('<br><strong>This script is only meant to run at the command line.</strong>');
}

define('SYSTEM_LOGGING', true);
define('NL', "\r\n");

chdir(__DIR__);
require_once('./vendor/autoload.php');
require_once('./include/global.php');
require_once('./lib/functions.php');
$rrdp_help_messages = $rrdp_help_messages ?? [];

// process calling arguments
$parms = $_SERVER['argv'];
array_shift($parms);

$microtime_start = microtime(true);

$systemd = false;
$wizard  = false;
$force   = false;

if (__sizeof($parms) != 0) {
	foreach ($parms as $parameter) {
		@[$arg, $value] = @explode('=', $parameter);

		switch ($arg) {
			case '-s':
			case '-systemd':
				$systemd = true;

				break;
			case '-w':
			case '--wizard':
				$wizard = true;

				break;
			case '--force':
			case '-f':
				$force = true;

				break;
			case '-v':
			case '--version':
				display_version();
				exit;
			case '-h':
			case '--help':
				display_help();
				exit;
			default:
				print 'ERROR: Invalid Parameter ' . $parameter . NL . NL;
				display_help();
				exit;
		}
	}
}

// ---------------------------- SYSTEM SETUP ROUTINE --------------------------------------

if (!file_exists('./include/config') || $wizard === true) {
	if ($systemd === true) {
		rrd_system__system_die('Please run "rrdtool-proxy.php -w" to start the proxy wizard.');
	} else {
		// configure proxy
		init_wizard();
	}
} else {
	include_once('./include/config');

	if (empty($rrdp_config) || !array_key_exists('version', $rrdp_config) || version_compare($rrdp_config['version'], RRDP_VERSION, '<')) {
		// invalid configuration or version upgrade requires reconfiguration
		if ($systemd === true) {
			rrd_system__system_die('Proxy has not been configured properly. Please re-run "rrdtool-proxy.php -w" to config the proxy wizard properly.');
		}
		init_wizard();
	}

	// regular system start
	if ($systemd === false) {
		rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Initiate system startup', 'SYS', SEVERITY_LEVEL_INFORMATIONAL);
		fwrite(STDOUT, '\e[8;50;80t');
		fwrite(STDOUT, ANSI_ERASE_SCREEN . ANSI_ERASE_BUFFER . ANSI_POS_TOP_LEFT . ANSI_BOLD . ANSI_YELLOW_FG . ANSI_BLUE_BG);
		fwrite(STDOUT, '   RRDtool Proxy Server Startup                                                 ' . ANSI_RESET . NL);
	}

	// No Windows, please ;)
	$support_os = strstr(PHP_OS, 'WIN') ? false : true;
	rrd_system__system_boolean_message('test: operation system supported', $support_os, true);

	// check PHP version
	$php_version =  (!defined('PHP_VERSION_ID') || (PHP_VERSION_ID < RRDP_PHP_VERSION_REQUIRED)) ? false : true;
	rrd_system__system_boolean_message('test: php version', $php_version, true);

	// RRDtool Proxy has already been started ?
	$not_running = is_rrdtool_proxy_running();
	rrd_system__system_boolean_message('test: no proxy instance running', $not_running, true, $force);

	// RRDtool Cache Daemon has already been started ?
	unset($output);
	$not_running = is_rrdcached_running();
	rrd_system__system_boolean_message('test: no cache instance running', $not_running, true);

	// check state of required and optional php modules
	rrd_system__system_boolean_message('test: php module \'sockets\'', extension_loaded('sockets'), true);
	rrd_system__system_boolean_message('test: php module \'posix\'', extension_loaded('posix'), true);
	rrd_system__system_boolean_message('test: php module \'pcntl\'', extension_loaded('pcntl'), true);
	rrd_system__system_boolean_message('test: php module \'gmp\'', extension_loaded('gmp'), true);
	rrd_system__system_boolean_message('test: php module \'openssl\'', extension_loaded('openssl'), true);
	rrd_system__system_boolean_message('test: php module \'zlib\'', extension_loaded('zlib'), true);

	exec('ulimit -n', $max_open_files);
	$pid_of_php = getmypid();
	exec("ls -l /proc/$pid_of_php/fd/ | wc -l", $open_files);

	if ($max_open_files[0] == 'unlimited') {
		$max_open_files[0] = 1048576;
	}

	rrd_system__system_boolean_message('test: max. number of open files [' . $max_open_files[0] . ']', $max_open_files[0], true);
	rrd_system__system_boolean_message('test: max. number of connections in backlog [' . SOMAXCONN . ']', SOMAXCONN, true);
}

// ---------------------------- BEGIN - SYSTEM STARTUP ROUTINE --------------------------------------

// EOF also reports a child that exits before completing startup.
$startup = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);

if ($startup === false) {
	rrd_system__system_die('Unable to create the startup notification pipe.');
}

$pid = pcntl_fork();

if ($pid == -1) {
	// oops ... something went wrong :/
	rrd_system__system_boolean_message('init: proxy master process', false, true);

	return false;
}

if ($pid == 0) {
	fclose($startup[0]);
	$sid = posix_setsid();
	rrd_system__system_boolean_message('init: detach master process', $sid, true);
} else {
	fclose($startup[1]);
	$ready = fread($startup[0], 1);
	fclose($startup[0]);
	exit($ready === '1' ? 0 : 1);
}

// load configuration and config arrays
chdir(__DIR__);
require_once('./include/global.php');
require_once('./include/config');
@include_once('./include/clients');
@include_once('./include/proxies');

// install signal handler
pcntl_signal(SIGHUP, 'rrdp_sig_handler');
pcntl_signal(SIGUSR1, 'rrdp_sig_handler');
pcntl_signal(SIGUSR2, 'rrdp_sig_handler');

// setup running config
rrdp_system__encryption_init();

$rrdp_config['path_base']      = __DIR__;
$rrdp_config['path_cli']       = $rrdp_config['path_base'] . '/cli';
$rrdp_config['path_include']   = $rrdp_config['path_base'] . '/include';
$rrdp_config['path_library']   = $rrdp_config['path_base'] . '/lib';

$rrdp_config['start']          = microtime(true);
$rrdp_config['last_sync']      = true;
$rrdp_config['remote_clients'] = isset($rrdp_remote_clients) ? $rrdp_remote_clients : [];
$rrdp_config['remote_proxies'] = isset($rrdp_remote_proxies) ? $rrdp_remote_proxies : [];
$rrdp_config['address']        = ($rrdp_config['ip_version'] == 4) ? $rrdp_config['address_4'] : $rrdp_config['address_6'];

// configure socket server presets
declare(ticks = 10);
ini_set('default_socket_timeout', '10');
ini_set('max_execution_time', '0');
ini_set('memory_limit', '1024M');
error_reporting(E_ALL ^ E_NOTICE);

$__server_listening = true;
$rrdp_msr_buffer    = [];
$rrdp_buffers       = ['logging_buffered' => [], 'logging_snmp' => [] ];

// set up an admin socket for proxy administration
$rrdp_admin_resource_id = 0;
$rrdp_admin             = @socket_create(($rrdp_config['ip_version'] == 4) ? AF_INET : AF_INET6 , SOCK_STREAM, SOL_TCP);

if ($rrdp_admin === false) {
	rrd_system__system_die(NL . 'Unable to create socket. Error: ' . socket_strerror(socket_last_error()) . NL);
} else {
	$rrdp_admin_resource_id = rrdp_system__get_resource_id($rrdp_admin);
}
@socket_set_option($rrdp_admin, SOL_SOCKET, SO_REUSEADDR, 1);

if (!@socket_bind($rrdp_admin, (($rrdp_config['ip_version'] == 6) ? '::1' : '127.0.0.1'), $rrdp_config['port_admin'])) {
	rrd_system__system_die(NL . 'Unable to bind socket to \'' . $rrdp_config['address'] . ':' . $rrdp_config['port_admin'] . '\'' . NL . 'Error: ' . socket_strerror(socket_last_error()) . NL);
}
socket_set_nonblock($rrdp_admin);

if (!socket_listen($rrdp_admin)) {
	rrd_system__system_die('Unable to listen on the administration socket.');
}
rrd_system__system_boolean_message('init: tcp admin socket #' . $rrdp_admin_resource_id, $rrdp_admin, true);
rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Start listening to port ' . $rrdp_config['address'] . ':' . $rrdp_config['port_admin'], 'SYS', SEVERITY_LEVEL_NOTIFICATION);

// set up a client socket handling requests against RRDtool
$rrdp_client_resource_id = 0;
$rrdp_client             = @socket_create((($rrdp_config['ip_version'] == 4) ? AF_INET : AF_INET6), SOCK_STREAM, SOL_TCP);

if ($rrdp_client === false) {
	rrd_system__system_die(NL . 'Unable to create socket. Error: ' . socket_strerror(socket_last_error()) . NL);
} else {
	$rrdp_client_resource_id = rrdp_system__get_resource_id($rrdp_client);
}
@socket_set_option($rrdp_client, SOL_SOCKET, SO_REUSEADDR, 1);

if (!@socket_bind($rrdp_client, $rrdp_config['address'], $rrdp_config['port_client'])) {
	rrd_system__system_die(NL . 'Unable to bind socket to \'' . $rrdp_config['address'] . ':' . $rrdp_config['port_client'] . '\'' . NL . 'Error: ' . socket_strerror(socket_last_error()) . NL);
}
socket_set_nonblock($rrdp_client);

if (!socket_listen($rrdp_client)) {
	rrd_system__system_die('Unable to listen on the client socket.');
}
rrd_system__system_boolean_message('init: tcp client socket #' . $rrdp_client_resource_id, $rrdp_client, true);
rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Start listening to port ' . $rrdp_config['address'] . ':' . $rrdp_config['port_client'], 'SYS', SEVERITY_LEVEL_NOTIFICATION);

$rrdp_clients            = [];
$rrdp_ipc_sockets        = [];
$rrdp_admin_sockets      = [];
$rrdp_admin_clients      = [];
$rrdp_ipc_server_sockets = [];

// start RRDCached if configured
if ($rrdp_config['path_rrdcached']) {
	$current_working_directory = realpath('');
	$rrdcached_cmd             = [
			$rrdp_config['path_rrdcached'],
			'-l', 'unix:' . $current_working_directory . '/run/rrdcached.sock',
			'-w', (string) $rrdp_config['rrdcache_update_cycle'],
	];

	if ($rrdp_config['rrdcache_update_delay']) {
		array_push($rrdcached_cmd, '-z', (string) $rrdp_config['rrdcache_update_delay']);
	}

	array_push($rrdcached_cmd,
		'-f', (string) $rrdp_config['rrdcache_life_cycle'],
		'-p', $current_working_directory . '/run/rrdcached.pid',
		'-t', (string) $rrdp_config['rrdcache_write_threads'],
		'-j', $current_working_directory . '/run/journal',
		'-B', $rrdp_config['path_rra'],
		'-O'
	);

	rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Initiate RRDcached daemon system startup - ' . implode(' ', $rrdcached_cmd), 'SYS', SEVERITY_LEVEL_INFORMATIONAL);
	$rrdcached = proc_open($rrdcached_cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);

	$stdout = stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	$stderr = stream_get_contents($pipes[2]);
	fclose($pipes[2]);
	proc_close($rrdcached);

	// Feedback from replicator required - let's wait for a sec
	usleep(1000000);
	$rrdcached_pid = trim(file_get_contents($current_working_directory . '/run/rrdcached.pid'));
	rrd_system__system_boolean_message('init: rrdcached daemon [PID: ' . $rrdcached_pid . ']', $rrdcached_pid, false);

	if ($stderr) {
		rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'ERROR: RRDcached daemon - ' . $stderr, 'SYS', SEVERITY_LEVEL_ALERT);
	}

	if ($rrdcached_pid) {
		rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'STATUS: RRDcached daemon [PID: ' . $rrdcached_pid . '] running.', 'SYS', SEVERITY_LEVEL_NOTIFICATION);
	}
} else {
	$rrdcached_pid = 0;
}

// start replication master
// socket_create_pair(AF_UNIX, SOCK_STREAM, 0, $ipc_sockets);
// list($ipc_socket_parent, $ipc_socket_child) = $ipc_sockets;
// $key = intval($ipc_socket_child);
// $rrdp_repl_master_pid = handle_child_processes($ipc_sockets, 1, false);
// $rrdp_clients[$rrdp_repl_master_pid]['ip'] = '127.0.0.1';
// $rrdp_clients[$rrdp_repl_master_pid]['ipc'] = $key;
// $rrdp_clients[$rrdp_repl_master_pid]['type'] = 'M';
// $rrdp_ipc_sockets[$key] = $ipc_sockets;

// start replication slaves
// foreach($rrdp_config['remote_proxies'] as $proxy_ip => $proxy_settings) {
//	socket_create_pair(AF_UNIX, SOCK_STREAM, 0, $ipc_sockets);
//	list($ipc_socket_parent, $ipc_socket_child) = $ipc_sockets;
//	$key = intval($ipc_socket_child);
//	$rrdp_repl_slave_pid = handle_child_processes($ipc_sockets, 2, false, $proxy_ip);
//	$rrdp_clients[$rrdp_repl_slave_pid]['ip'] = '127.0.0.1';
//	$rrdp_clients[$rrdp_repl_slave_pid]['ipc'] = $key;
//	$rrdp_clients[$rrdp_repl_slave_pid]['type'] = 'S';
//	$rrdp_ipc_sockets[$key] = $ipc_sockets;
// }
$rrdp_replicator_pid = 'undefined';

// Feedback from replicator required - let's wait for another sec
usleep(1000000);

// limit the number max. connections in relation to the number of open files this system supports
exec('ulimit -n', $max_open_files);
$pid_of_php = getmypid();
exec("ls -l /proc/$pid_of_php/fd/ | wc -l", $open_files);

if ($max_open_files[0] == 'unlimited') {
	$max_open_files[0] = 1048576;
}
$rrdp_config['max_cnn'] = intval(((int) $max_open_files[0] - (int) $open_files[0]) / 2 - (int) $rrdp_config['max_admin_cnn'] * 2 - 100); // use a buffer of 100 open files

// return system info
fwrite(STDOUT, rrdp_cmd__show_version($systemd) . NL);

if ($systemd) {
	$pid_text = (string) posix_getpid();

	if (file_put_contents('./run/rrdtool-proxy.pid', $pid_text) !== strlen($pid_text)) {
		rrd_system__system_die('Unable to write the proxy PID file.');
	}
}

pcntl_signal(SIGTERM, 'rrdp_sig_handler', false);

$unixAdminSocketPath = is_string($rrdp_config['admin_socket'] ?? null) && $rrdp_config['admin_socket'] !== ''
		? $rrdp_config['admin_socket']
		: UnixAdminClient::DEFAULT_SOCKET_PATH;

$unixAdminRouter = AdminCommandRouter::createDefault(
	ProxyContext::fromArrays(
		$rrdp_config,
		is_array($rrdp_status ?? null) ? $rrdp_status : [],
		$rrdp_msr_buffer,
	),
	(int) $rrdp_config['start'],
	rrdp_system__reload(...),
	static function () use (&$rrdp_clients, &$rrdp_admin_clients, &$rrdp_config): array {
		return [
				'active_workers' => count($rrdp_clients),
				'admin_clients'  => count($rrdp_admin_clients),
				'remote_clients' => count($rrdp_config['remote_clients']),
				'remote_proxies' => count($rrdp_config['remote_proxies']),
		];
	},
);

$unixAdminAuthorizer = PeerCredentialAuthorizer::forServiceUser('cacti');
$unixAdminServer     = new UnixAdminServer($unixAdminSocketPath, $unixAdminRouter, $unixAdminAuthorizer);
$unixAdminServer->start();
$unixAdminSocket     = $unixAdminServer->socket();
$unixAdminResourceId = $unixAdminSocket !== null ? rrdp_system__get_resource_id($unixAdminSocket) : null;

rrd_system__system_boolean_message('init: unix admin socket ' . $unixAdminSocketPath, $unixAdminSocket !== null, true);

fwrite($startup[1], '1');
fclose($startup[1]);

// ---------------------------- END - SYSTEM STARTUP ROUTINE ----------------------------

while ($__server_listening) {
	$write  = [];
	$except = [];

	$tv_sec = 2;

	rrdp_msr__block_write();
	rrdp_system__check();

	// setup clients listening to socket for reading
	$read = [];

	// #TODO do not listen to client connection requests as long as the system is not in state fully-synced
	if ($rrdp_config['last_sync'] !== false) {
		$read[0] = $rrdp_client;
	}
	$read[1] = $rrdp_admin;

	if ($unixAdminSocket !== null) {
		$read[] = $unixAdminSocket;
	}

	// and then check child processes
	foreach ($rrdp_clients as $child_pid => $client) {
		$child_status = pcntl_waitpid($child_pid, $status, WNOHANG);

		if ($child_status == -1 || $child_status > 0) {
			rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'REMOVAL OF PID [' . $child_pid . ']', 'SYS', SEVERITY_LEVEL_NOTIFICATION);
			unset($rrdp_ipc_sockets[$rrdp_clients[$child_pid]['ipc']]);
			unset($rrdp_clients[$child_pid]);
		} else {
			$key = $rrdp_clients[$child_pid]['ipc'];

			// rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'WAITING FOR ' . $child_pid, 'SYS', SEVERITY_LEVEL_ALERT);
			if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
				$read[] = $rrdp_ipc_sockets[$key][1];
			}
		}
	}

	// all admin connections need to be monitored for changes, too
	if (sizeof($rrdp_admin_clients) > 0) {
		foreach ($rrdp_admin_clients as $rrdp_admin_client) {
			$read[] = $rrdp_admin_client['socket'];
		}
	}
	$ready = @socket_select($read, $write, $except, $tv_sec);

	pcntl_signal_dispatch();

	if (rrdp_system__reload_flag()) {
		rrdp_system__reload_flag(false);
		rrdp_system__reload();
	}

	if ($ready) {
		foreach ($read as $read_socket_index => $read_socket) {
			$read_socket_resource_id = rrdp_system__get_resource_id($read_socket);

			if ($unixAdminResourceId !== null && $read_socket_resource_id === $unixAdminResourceId) {
				$unixAdminServer->acceptOnce();

				continue;
			}

			if ($read_socket_resource_id == $rrdp_client_resource_id) {
				// a default client is trying to connect
				if ($rrdp_config['max_cnn'] > __sizeof($rrdp_clients)) {
					$socket_descriptor = socket_accept($read_socket);
					socket_getpeername($socket_descriptor, $ip);

					// verify authorization
					if (array_key_exists($ip, $rrdp_config['remote_clients']) === true) {
						// setup IPC
						if (@socket_create_pair(AF_UNIX, SOCK_STREAM, 0, $ipc_sockets) === false) {
							if ($socket_descriptor instanceof Socket) {
								@socket_close($socket_descriptor);
							}
							rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Unable to create IPC socket pair for client [IP: ' . $ip . '].', 'SYS', SEVERITY_LEVEL_ERROR);
						} else {
							[$ipc_socket_parent, $ipc_socket_child] = $ipc_sockets;
							$socket_resource_id                     = rrdp_system__get_resource_id($ipc_socket_child);

							// fork a child process for that connection
							$pid = handle_child_processes($ipc_sockets, 3, $rrdp_client, $socket_descriptor);

							if ($pid > 0) {
								$rrdp_clients[$pid]['ip']              = $ip;
								$rrdp_clients[$pid]['ipc']             = $socket_resource_id;
								$rrdp_clients[$pid]['type']            = 'C';
								$rrdp_clients[$pid]['client_socket']   = $socket_descriptor;
								$rrdp_ipc_sockets[$socket_resource_id] = $ipc_sockets;

								rrdp_system__update('max_client_connections');
								rrdp_system__logging(LOGGING_LOCATION_BUFFERED, '#' . $socket_resource_id . ' Default connection request [IP: ' . $ip . '] granted.', 'ACL', SEVERITY_LEVEL_DEBUG);
							}
						}
					} else {
						@socket_write($socket_descriptor, 'ERROR: Access denied.' . NL);
						@socket_close($socket_descriptor);
						rrdp_system__count('connections_refused');
						rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Client connection request [IP: ' . $ip . '] rejected.', 'ACL', SEVERITY_LEVEL_WARNING);
					}
				} else {
					rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Critical: Maximum number of client connections has been exhausted. Check system setup ("ulimit -n")!', 'SYS', SEVERITY_LEVEL_ALERT);
					$socket_descriptor = socket_accept($read_socket);
					@socket_write($socket_descriptor, 'ERROR: Too many open connections.' . NL);
					@socket_close($socket_descriptor);
				}
			} elseif ($read_socket_resource_id == $rrdp_admin_resource_id) {
				// check if this is a new service client that is trying to connect
				if ($rrdp_config['max_admin_cnn'] > __sizeof($rrdp_admin_clients)) {
					$socket_descriptor = socket_accept($read_socket);

					// check if the new client has the permission to connect
					socket_getpeername($socket_descriptor, $ip);

					// take care of IPv6, IPv4 and embedded IPv4 addresses
					if (in_array($ip, ['127.0.0.1', 'localhost', '::1', '::ffff:127.0.0.1'], true)) {
						if (!in_array($socket_descriptor, $rrdp_admin_sockets, true)) {
							$socket_resource_id                      = rrdp_system__get_resource_id($socket_descriptor);
							$rrdp_admin_sockets[$socket_resource_id] = $socket_descriptor;
							$rrdp_admin_clients[$socket_resource_id] = ['socket' => $socket_descriptor, 'ip' => $ip, 'privileged' => false, 'logging_severity_console' => $rrdp_config['logging_severity_terminal'], 'logging_category_console' => $rrdp_config['logging_category_terminal'], 'debug' => false, 'type' => 'srv'];

							socket_write($socket_descriptor, rrdp_get_cacti_proxy_logo() . NL . NL);
							socket_write($socket_descriptor, RRDP_VERSION_FULL);
							socket_write($socket_descriptor, ANSI_RESET . ANSI_GREEN_FG . $rrdp_config['name'] . '>' . ANSI_RESET . ' ');

							rrdp_system__update('max_admin_connections');
							rrdp_system__logging(LOGGING_LOCATION_BUFFERED, '#' . $socket_resource_id . ' Service connection request [IP: ' . $ip . '] granted.', 'ACL', SEVERITY_LEVEL_DEBUG);
						}
					} elseif ($ip == $rrdp_config['slave']) {
						$socket_resource_id                      = rrdp_system__get_resource_id($socket_descriptor);
						$rrdp_admin_sockets[$socket_resource_id] = $socket_descriptor;
						$rrdp_admin_clients[$socket_resource_id] = ['socket' => $socket_descriptor, 'ip' => $ip, 'privileged' => false, 'debug' => false, 'type' => 'msr'];
						rrdp_system__logging(LOGGING_LOCATION_BUFFERED, '#' . $socket_resource_id . ' RRDtool-Proxy slave connection request [IP: ' . $ip . '] granted.', 'ACL', SEVERITY_LEVEL_INFORMATIONAL);
					} else {
						@socket_write($socket_descriptor, 'ERROR: Access denied.' . NL);
						@socket_close($socket_descriptor);
						rrdp_system__count('connections_refused');
						rrdp_system__logging(LOGGING_LOCATION_BUFFERED, '#[n/a] Service connection request [IP: ' . $ip . '] rejected.', 'ACL', SEVERITY_LEVEL_WARNING);

						break;
					}
				} else {
					rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Critical: Maximum number of admin connections has been exhausted. Check system setup ("ulimit -n")!', 'SYS', SEVERITY_LEVEL_ALERT);
					$socket_descriptor = socket_accept($read_socket);
					@socket_write($socket_descriptor, 'ERROR: Maximum number of service connections has been exceeded.' . NL);
					@socket_close($socket_descriptor);
				}
			} elseif ($rrdp_replicator_pid !== 'undefined' && $read_socket_resource_id == $rrdp_clients[$rrdp_replicator_pid]['ipc']) {
				// === REPLICATOR IPC message ===
				$input = '';

				// handle IPC with the replicator separately
				while (1) {
					$recv = socket_read($read_socket, 100000, PHP_BINARY_READ);

					if ($recv === false) {
						// replicator connection timeout
						rrdp_system__count('connections_timeout');
						rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'IPC connection timeout to REPLICATOR detected.', 'IPC', SEVERITY_LEVEL_CRITICAL);
						// close IPC child socket

						break;
					}

					if ($recv == '') {
						// session closed by replicator
						if ($input) {
							rrdp_system__replicator($input);
							rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'IPC connection closed by REPLICATOR', 'IPC', SEVERITY_LEVEL_WARNING);
						}

						break;
					} else {
						$input .= $recv;

						if (substr($input, -1) == "\n") {
							rrdp_system__replicator($input);

							continue 2;
						} else {
							continue;
						}
					}
				}
			} else {
				// handle established connections

				if (isset($rrdp_ipc_sockets[$read_socket_resource_id])) {
					// === CLIENT IPC message ===
					$input = '';

					while (1) {
						$recv = socket_read($read_socket, 100000, PHP_BINARY_READ);

						if ($recv === false) {
							// timeout
							rrdp_system__count('connections_timeout');
							rrdp_system__logging(LOGGING_LOCATION_BUFFERED, '#' . $read_socket_resource_id . ' IPC connection timeout detected.', 'IPC', SEVERITY_LEVEL_CRITICAL);

							// close IPC child socket
							break;
						}

						if ($recv == '') {
							// session closed by child process
							if ($input) {
								rrdp_system__client($input);
								rrdp_system__logging(LOGGING_LOCATION_BUFFERED, '#' . $read_socket_resource_id . ' IPC connection closed by child process', 'IPC', SEVERITY_LEVEL_DEBUG);
							}
							@socket_close($read_socket);

							break;
						} else {
							$input .= $recv;

							if (substr($input, -1) == "\n") {
								rrdp_system__client($input);

								continue 2;
							} else {
								continue;
							}
						}
					}
					unset($rrdp_ipc_sockets[$read_socket_resource_id]);

					continue;
				}

				if (isset($rrdp_admin_sockets[$read_socket_resource_id])) {
					// === this is a service connection - means default or master-slave ===
					$recv = @socket_read($read_socket, 100000, PHP_BINARY_READ);
					rrdp_system__count('srv_bytes_received', rrdp_system__calc_bytes($recv));

					if ($recv === false) {
						// connection lost :(
						socket_shutdown($read_socket);
						socket_close($read_socket);
						rrdp_system__count('srv_connection_broken');
						unset($rrdp_admin_clients[$read_socket_resource_id]);

						continue;
					}

					if ($recv == "\n") {
						// end of transmission
					} elseif ($recv) {
						if (isset($options)) {
							unset($options);
						}
						$recv = trim($recv);

						if (strpos($recv, ' ') !== false) {
							// correct multiple blanks in sequence automatically as well as tabs
							$recv        = preg_replace('/[[:blank:]]+/', ' ', $recv);
							$recv        = str_replace("\t", '', $recv);
							$options     = explode(' ', $recv, 2);
							$cmd         = $options[0];
							$cmd_options = explode(' ', $options[1]);
						} else {
							$cmd         = $recv;
							$cmd_options = [];
						}

						// this is a standard service client
						if ($cmd) {
							rrdp_system__count('queries_system');
							$root = $rrdp_help_messages['?'][(($rrdp_admin_clients[$read_socket_resource_id]['privileged']) ? 1 : 0)];

							if (isset($rrdp_aliases[$cmd])) {
								// replace aliases
								$cmd = $rrdp_aliases[$cmd];
							} else {
								// try auto-completion if necessary
								if (!isset($root[$cmd]) && strlen($cmd) >= 2) {
									$found = false;

									foreach ($root as $root_key => $root_value) {
										if (strpos($root_key, $cmd) === 0) {
											if ($found === false) {
												$found = $root_key;
											} else {
												// two or more candidates available
												rrdp_system__socket_write($read_socket, "% Unspecific command \"$cmd\" - use \"?\" for a list of valid commands." . NL);
												rrdp_system__return_prompt($read_socket);

												continue 2;
											}
										}
									}
									$cmd = ($found === false) ? $cmd : $found;
								}
							}

							if ($cmd != 'list') {
								// verify if permissions are ok before going on
								if (!isset($root[$cmd])) {
									rrdp_system__socket_write($read_socket, '% Unrecognized command' . NL);
									rrdp_system__return_prompt($read_socket);

									continue;
								}

								if (is_array($cmd_options)) {
									$root = $root[$cmd];

									// Use auto-completion for parameters if possible
									foreach ($cmd_options as $cmd_option_index => $cmd_option_value) {
										if ($cmd_option_value == '?') {
											if (isset($root['?'])) {
												rrdp_cmd__list($read_socket, array_slice($cmd_options, $cmd_option_index + 1), $root);
											} else {
												rrdp_system__socket_write($read_socket, ' | Output modifiers' . NL);
											}
											rrdp_system__return_prompt($read_socket);

											break 2;
										}

										if (isset($root['?'])) {
											if (strlen($cmd_option_value) >= 2) {
												$found = false;

												foreach ($root['?'] as $root_key => $root_value) {
													if (strpos($root_key, $cmd_option_value) === 0) {
														if ($found === false) {
															$found = $root_key;
														} else {
															// two or more candidates available
															rrdp_system__socket_write($read_socket, "% Unspecific argument \"$cmd_option_value\" - use \"?\" for a list of valid commands." . NL);

															continue 2;
														}
													}
												}

												if ($found) {
													$cmd_options[$cmd_option_index] = $found;
													$root                           = $root['?'][$found];

													continue;
												}
											} else {
												if (isset($root['?'][$cmd_option_value])) {
													$root = $root['?'][$cmd_option_value];

													continue;
												}
											}
										} else {
											// output filter flags
										}
									}
								}
							}

							if (function_exists('rrdp_cmd__' . $cmd)) {
								// valid main function call
								$rrdp_function = 'rrdp_cmd__' . $cmd;
								$rrdp_function($read_socket, $cmd_options);
							} else {
								// unknown command
								rrdp_system__socket_write($read_socket, '% Unrecognized command' . NL);
							}
						}
						// return prompt
						rrdp_system__return_prompt($read_socket);
					} else {
						socket_close($read_socket);
						unset($rrdp_admin_clients[$read_socket_resource_id]);
						unset($rrdp_admin_sockets[$read_socket_resource_id]);
						rrdp_system__count('aborted_clients');

						continue;
					}
				}
			}
		}
	} else {
		continue;
	}
}

// ####################################   MSR FUNCTIONS   ####################################

/**
 * Flushes any buffered MSR (multi-server replication) commands whose 10-second
 * timeframe has elapsed to per-peer files under ./msr/, or clears the buffer
 * entirely if there are no configured remote proxies.
 *
 * @return void
 */
function rrdp_msr__block_write() {
	global $rrdp_config, $rrdp_msr_buffer, $rrdp_msr_flushed;

	$current_time      = time();
	$current_timeframe = $current_time + $current_time % 10;

	if (__sizeof($rrdp_config['remote_proxies']) > 0) {
		if (__sizeof($rrdp_msr_buffer) > 0) {
			foreach ($rrdp_msr_buffer as $timeframe => $msr_commands) {
				if ($timeframe < $current_timeframe) {
					$complete = true;

					foreach ($rrdp_config['remote_proxies'] as $ip => $fingerprint) {
						// write only the commands this peer has not received yet, so a retry does not duplicate data
						$pending = array_diff_key($msr_commands, $rrdp_msr_flushed[$timeframe][$ip] ?? []);

						if (!$pending) {
							continue;
						}

						$buffer = '';

						foreach ($pending as $id => $cmd) {
							$buffer .= $id . "\t" . $cmd . NL;
						}

						$msr_sub_folder = './msr/' . $ip;

						if (!is_dir($msr_sub_folder)) {
							@mkdir($msr_sub_folder, 0700, true);
						}

						$msr_file = $msr_sub_folder . '/' . $timeframe;

						// create owner-only from the start, and tighten files that already exist
						$old_umask = umask(0077);
						$fp        = @fopen($msr_file, 'a');
						umask($old_umask);

						$written = false;

						if ($fp !== false) {
							@chmod($msr_file, 0600);
							$stat        = fstat($fp);
							$size_before = $stat                === false ? false : $stat['size'];
							$written     = fwrite($fp, $buffer) === strlen($buffer) && fflush($fp);

							// roll a partial append back so the next attempt writes the block exactly once
							if (!$written && $size_before !== false) {
								ftruncate($fp, $size_before);
							}

							fclose($fp);
						}

						if ($written) {
							$rrdp_msr_flushed[$timeframe][$ip] = ($rrdp_msr_flushed[$timeframe][$ip] ?? []) + array_fill_keys(array_keys($pending), true);
						} else {
							$complete = false;
							rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'MSR: unable to write replication block ' . $timeframe . ' for peer ' . $ip . ', will retry', 'MSR', SEVERITY_LEVEL_ERROR);
						}
					}

					if ($complete) {
						unset($rrdp_msr_buffer[$timeframe], $rrdp_msr_flushed[$timeframe]);
					}
				}
			}
		}
	} else {
		// clear msr buffer
		$rrdp_msr_buffer  = [];
		$rrdp_msr_flushed = [];
	}

	return;
}

// ####################################   INTERNAL FUNCTIONS   ####################################

/**
 * Tracks whether a SIGHUP configuration reload has been requested.
 *
 * @param bool|null $newValue
 *
 * @return bool
 */
function rrdp_system__reload_flag(?bool $newValue = null): bool {
	static $reloadRequested = false;

	if ($newValue !== null) {
		$reloadRequested = $newValue;
	}

	return $reloadRequested;
}

/**
 * Reloads client allowlists, cluster peer definitions, and RSA key material
 * without disconnecting active sessions.
 *
 * @return array{ok: bool, message?: string}
 */
function rrdp_system__reload(): array {
	global $rrdp_config;

	$loadRegistry = static function (string $path, string $varName): array {
		if (!is_file($path)) {
			return [];
		}

		include $path;
		$defined = get_defined_vars();
		$value   = $defined[$varName] ?? null;

		return is_array($value) ? $value : [];
	};

	$rrdp_config['remote_clients'] = $loadRegistry('./include/clients', 'rrdp_remote_clients');
	$rrdp_config['remote_proxies'] = $loadRegistry('./include/proxies', 'rrdp_remote_proxies');

	rrdp_system__encryption_init();

	$message = sprintf(
		'Reloaded %d client(s), %d peer(s), and RSA key material.',
		count($rrdp_config['remote_clients']),
		count($rrdp_config['remote_proxies']),
	);

	rrdp_system__logging(LOGGING_LOCATION_BUFFERED, $message, 'SYS', SEVERITY_LEVEL_NOTIFICATION);

	return [
			'ok'      => true,
			'message' => $message,
	];
}

/**
 * Runs periodic (every 30s) health checks: monitors RRA/MSR filesystem disk
 * usage and logs warning/alert/critical messages as free space thresholds are
 * crossed.
 *
 * @return void
 */
function rrdp_system__check() {
	global $rrdp_config, $rrdp_status;

	$current_time = time();
	$first_run    = false;

	if (!isset($rrdp_config['last_system_check'])) {
		$rrdp_config['last_system_check'] = $current_time;
		$first_run                        = true;
	}

	if ($first_run || $rrdp_config['last_system_check'] < ($current_time - 30)) {
		// Status - Filesystem RRA
		if (is_dir($rrdp_config['path_rra'])) {
			$rra_disk_status = rrdp_disk_status($rrdp_config['path_rra']);
			$disk_states     = explode(' ', $rra_disk_status);

			if (is_array($disk_states) && __sizeof($disk_states) > 0) {
				foreach ($disk_states as $disk_state) {
					[$type, $value] = explode(':', $disk_state);

					if (isset($rrdp_status['rra_disk_' . $type])) {
						$rrdp_status['rra_disk_' . $type] = $value;
					}
				}

				if ($rrdp_status['rra_disk_size'] && $rrdp_status['rra_disk_avail']) {
					$ratio = $rrdp_status['rra_disk_avail'] / $rrdp_status['rra_disk_size'];

					if ($ratio <= 0.1) {
						rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'RRA disk usage threshold of 90% with ' . intval($ratio * 100) . '% exceeded', 'SYS', SEVERITY_LEVEL_CRITICAL);
						// TODO - SNMPTrap
					} elseif ($ratio <= 0.15) {
						rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'RRA disk usage threshold of 85% with ' . intval($ratio * 100) . '% exceeded', 'SYS', SEVERITY_LEVEL_ALERT);
						// TODO - SNMPTrap
					} elseif ($ratio <= 0.25) {
						rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'RRA disk usage threshold of 75% with ' . intval($ratio * 100) . '% exceeded', 'SYS', SEVERITY_LEVEL_WARNING);
						// TODO - SNMPTrap
					}
				}
			}
		}

		// Status - Filesystem MSR
		$msr_disk_status = rrdp_disk_status('./msr');
		$disk_states     = explode(' ', $msr_disk_status);

		if (is_array($disk_states) && __sizeof($disk_states) > 0) {
			foreach ($disk_states as $disk_state) {
				[$type, $value] = explode(':', $disk_state);

				if (isset($rrdp_status['msr_disk_' . $type])) {
					$rrdp_status['msr_disk_' . $type] = $value;
				}
			}
		}

		if ($rrdp_status['msr_disk_size'] && $rrdp_status['msr_disk_avail']) {
			$ratio = $rrdp_status['msr_disk_avail'] / $rrdp_status['msr_disk_size'];

			if ($ratio <= 0.1) {
				rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'MSR disk usage threshold of 90% with ' . intval($ratio * 100) . '% exceeded', 'SYS', SEVERITY_LEVEL_CRITICAL);
				// TODO - SNMPTrap
			} elseif ($ratio <= 0.15) {
				rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'MSR disk usage threshold of 85% with ' . intval($ratio * 100) . '% exceeded', 'SYS', SEVERITY_LEVEL_ALERT);
				// TODO - SNMPTrap
			} elseif ($ratio <= 0.25) {
				rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'MSR disk usage threshold of 75% with ' . intval($ratio * 100) . '% exceeded', 'SYS', SEVERITY_LEVEL_WARNING);
				// TODO - SNMPTrap
			}
		}

		$rrdp_config['last_system_check'] = $current_time;
	}

	return;
}

/**
 * Generates (if missing) and loads this proxy's RSA key pair, populating
 * $rrdp_config['encryption'] with the public/private keys and the public key's
 * md5 fingerprint.
 *
 * @return void
 */
function rrdp_system__encryption_init() {
	global $rrdp_config;

	if (!file_exists('./include/public.key') || !file_exists('./include/private.key')) {
		$private = RSA::createKey(2048);
		$public  = $private->getPublicKey();

		$rrdp_config['encryption']['public_key']  = $public;
		$rrdp_config['encryption']['private_key'] = $private;

		$keys_written = rrdp_write_key_pair('./include/public.key', (string) $public, './include/private.key', (string) $private);
		rrd_system__system_boolean_message('init: write RSA key pair', $keys_written, true);
	}
	@chmod('./include/private.key', 0600);

	$rrdp_config['encryption']['public_key'] = file_get_contents('./include/public.key');
	rrd_system__system_boolean_message('init: RSA public key', $rrdp_config['encryption']['public_key'], true);

	$rrdp_config['encryption']['private_key'] = file_get_contents('./include/private.key');
	rrd_system__system_boolean_message('init: RSA private key', $rrdp_config['encryption']['private_key'], true);

	try {
		$public_fingerprint  = RSA::loadPublicKey($rrdp_config['encryption']['public_key'])->getFingerprint('sha256');
		$private_fingerprint = RSA::loadPrivateKey($rrdp_config['encryption']['private_key'])->getPublicKey()->getFingerprint('sha256');
	} catch (Throwable $e) {
		$public_fingerprint = $private_fingerprint = false;
	}

	$keys_match = $public_fingerprint !== false && $private_fingerprint !== false && hash_equals($public_fingerprint, $private_fingerprint);
	rrd_system__system_boolean_message('init: RSA public/private key pair matches', $keys_match, true);

	$private                                             = RSA::loadPublicKey($rrdp_config['encryption']['public_key']);
	$rrdp_config['encryption']['public_key_fingerprint'] = $private->getFingerprint('md5');
}

/**
 * Handles a serialized IPC status update received from the replicator child
 * process: forwards debug log entries and starts/pauses the client listener
 * socket depending on the replicator's reported synchronization state.
 *
 * @param string $input
 *
 * @return void
 */
function rrdp_system__replicator($input) {
	global $rrdp_client, $rrd_config;

	$status = @unserialize($input, ['allowed_classes' => false]);

	if ($status !== false && $status['type']) {
		switch($status['type']) {
			case 'debug':
				rrdp_system__logging($status['debug']['location'], $status['debug']['msg'], $status['debug']['category'], $status['debug']['severity']);

				break;
			case 'status':
				if ($status['status'] == 'running') {
					@socket_listen($rrdp_client);
				} elseif ($status['status'] == 'synchronizing') {
					@socket_shutdown($rrdp_client);
				}

				break;
			default:
				// TODO undefined state
				break;
		}
	} else {
		// internal IPC error
		// TODO
	}
}

/**
 * Handles a serialized IPC status update received from a client-handling child
 * process: forwards debug log entries, merges any pending MSR commands into the
 * shared buffer, and rolls the reported counters/status into the global stats.
 *
 * @param string $input
 *
 * @return void
 */
function rrdp_system__client(&$input) {
	global $rrdp_msr_buffer;

	$status = @unserialize($input, ['allowed_classes' => false]);

	if ($status !== false && $status['type']) {
		if ($status['type'] == 'debug') {
			rrdp_system__logging($status['debug']['location'], $status['debug']['msg'], $status['debug']['category'], $status['debug']['severity']);
		}

		if (isset($status['msr_commands'])) {
			foreach ($status['msr_commands'] as $timeframe => $msr_commands) {
				if (!isset($rrdp_msr_buffer[$timeframe])) {
					$rrdp_msr_buffer[$timeframe] = [];
				}

				$rrdp_msr_buffer[$timeframe] += $msr_commands;
			}
		}

		foreach ($status as $status_variable => $status_value) {
			rrdp_system__count($status_variable, $status_value);
		}

		switch($status['status']) {
			case 'CLOSEDOWN_BY_SIGNAL':
			case 'CLOSEDOWN_BY_TIMEOUT':
			case 'CLOSEDOWN_BY_VIOLATION':
			case 'CLOSEDOWN_BY_CLIENT_CMD':
			case 'CLOSEDOWN_BY_CLIENT_DROP':
			case 'CLOSEDOWN_BY_CLIENT_AUTH':
			case 'CLOSEDOWN_BY_ENCRYPTION':
				rrdp_system__count('proc_' . strtolower($status['status']));

				break;
			default:
				// process is still running
				break;
		}
	}
}

/**
 * Logs a fatal message, signals the parent process to terminate, and
 * terminates this process.
 *
 * @param string $msg
 *
 * @return never
 */
function rrd_system__system_die($msg = '') {
	fwrite(STDERR, rtrim($msg) . PHP_EOL);
	exit(1);
}

/**
 * Prints a timestamped "[OK]"/"[FAILED]"/"[SKIPPED]" startup status line for
 * $msg, and (when $boolean_state is falsy and $exit is true) logs a critical
 * error and terminates the process via rrd_system__system_die().
 *
 * @param string $msg
 * @param mixed  $boolean_state
 * @param bool   $exit
 * @param bool   $skip
 *
 * @return void
 */
function rrd_system__system_boolean_message($msg, $boolean_state, $exit = false, $skip = false) {
	global $colors, $microtime_start, $systemd;

	$microtime_end = microtime(true);
	$color         = $skip ? $colors['warning'] : ($boolean_state ? $colors['normal'] : (($exit == true) ? $colors['error'] : $colors['warning']));
	$status        = $skip ? '[SKIPPED]' : ($boolean_state ? '[OK]' : '[FAILED]');

	$max_msg_length = 80 - 10 - strlen($status) - 1;

	if (strlen($msg) > $max_msg_length) {
		$msg = substr($msg, 0, $max_msg_length - 3) . '...';
	}

	if ($systemd === false) {
		fwrite(STDOUT, sprintf(NL . "[%.5f] %-{$max_msg_length}s " . ANSI_RESET . "{$color}%s" . ANSI_RESET, ($microtime_end - $microtime_start), $msg, $status));
	}

	if ($skip == false && $boolean_state == false && $exit == true) {
		rrdp_system__logging(LOGGING_LOCATION_BUFFERED, $msg, 'SYS', SEVERITY_LEVEL_CRITICAL);

		if ($systemd === true) {
			fwrite(STDOUT, sprintf(NL . "[%.5f] %-{$max_msg_length}s " . ANSI_RESET . "{$color}%s" . ANSI_RESET, ($microtime_end - $microtime_start), $msg, $status));
		}
		rrd_system__system_die(NL);
	} else {
		if (!defined('WIZARD_RUNNING')) {
			rrdp_system__logging(LOGGING_LOCATION_BUFFERED, $status . ' ' . $msg, 'SYS', SEVERITY_LEVEL_INFORMATIONAL);
		}
	}
}

/**
 * Returns the byte length of $str, using mbstring's 8-bit-safe strlen() when
 * mbstring function overloading is active.
 *
 * @param string $str
 *
 * @return int
 */
function rrdp_system__calc_bytes($str) {
	return (ini_get('mbstring.func_overload') ? mb_strlen($str, '8bit') : strlen($str));
}

/**
 * Increments a named counter in $rrdp_status by $value, wrapping it back to 0
 * before it would exceed a signed 32-bit integer.
 *
 * @param string $variable
 * @param int    $value
 *
 * @return bool
 */
function rrdp_system__count($variable, $value = 1) {
	global $rrdp_status;

	if (isset($rrdp_status[$variable])) {
		// use 32 bit counters only
		$rrdp_status[$variable] = (($rrdp_status[$variable] + $value) >= 2147483647) ? $rrdp_status[$variable] - 2147483647 + $value : $rrdp_status[$variable] + $value;

		return true;
	}

	return false;
}

/**
 * Recomputes a "max" style status counter (max_admin_connections or
 * max_client_connections) from the current number of connected clients.
 *
 * @param string $variable
 *
 * @return void
 */
function rrdp_system__update($variable) {
	global $rrdp_admin_clients, $rrdp_clients, $rrdp_status;

	switch($variable) {
		case 'max_admin_connections':
			if (__sizeof($rrdp_admin_clients) > $rrdp_status[$variable]) {
				$rrdp_status[$variable] = __sizeof($rrdp_admin_clients);
			}

			break;
		case 'max_client_connections':
			if (__sizeof($rrdp_clients) > $rrdp_status[$variable]) {
				$rrdp_status[$variable] = __sizeof($rrdp_clients);
			}

			break;
	}

	return;
}

/**
 * Writes the admin CLI prompt (reflecting privileged/debug mode) back to a
 * connected admin socket.
 *
 * @param resource|\Socket $socket
 *
 * @return void
 */
function rrdp_system__return_prompt($socket) {
	global $rrdp_admin_clients, $rrdp_config, $colors;

	$socket_resource_id = rrdp_system__get_resource_id($socket);

	if (array_key_exists($socket_resource_id, $rrdp_admin_clients)) {
		$prompt = ANSI_RESET . (($rrdp_admin_clients[$socket_resource_id]['debug']) ? $colors['debug'] : $colors['prompt']) . $rrdp_config['name'] . (($rrdp_admin_clients[$socket_resource_id]['privileged']) ? '#' : '>') . ANSI_RESET . ' ';
		rrdp_system__socket_write($socket, $prompt);
	}
}

/**
 * Writes $output to a socket (retrying on short writes) and, if $counter is
 * given, tallies the bytes sent against that named counter.
 *
 * @param resource|\Socket $socket
 * @param string           $output
 * @param string           $counter
 *
 * @return int|false
 */
function rrdp_system__socket_write($socket, $output, $counter = '') {
	$written = rrdp_socket_write_all($socket, $output);

	if ($written === false) {
		return false;
	}

	if ($counter) {
		rrdp_system__count($counter, rrdp_system__calc_bytes($output));
	}

	return $written;
}

/**
 * Optionally writes a final message, then closes a socket, either gracefully
 * (shutdown + close) or forcibly (SO_LINGER with a zero timeout, discarding
 * unsent data).
 *
 * @param resource|\Socket $socket
 * @param string|false     $msg
 * @param bool             $force
 *
 * @return bool
 */
function rrdp_system__socket_close($socket, $msg = false, $force = false) {
	if ($msg) {
		rrdp_system__socket_write($socket, $msg);
	}

	if ($force) {
		$linger =  ['l_linger' => 0, 'l_onoff' => 1];
		socket_set_option($socket, SOL_SOCKET, SO_LINGER, $linger);
		@socket_close($socket);
	} else {
		@socket_shutdown($socket, 2);
		@socket_close($socket);
	}

	return true;
}

/**
 * Computes a live (non-cached) value for a status variable such as
 * threads_connected, uptime, memory_usage, memory_peak_usage, or
 * connections_open.
 *
 * @param string $variable
 *
 * @return int|float|string
 */
function rrdp_system__status_live($variable) {
	global $rrdp_admin_clients, $rrdp_ipc_sockets, $rrdp_config;

	$status = 'n/a';

	switch($variable) {
		case 'threads_connected':
			$status = __sizeof($rrdp_admin_clients);

			break;
		case 'uptime':
			$status = microtime(true) - $rrdp_config['start'];

			break;
		case 'memory_usage':
			$status = memory_get_usage();

			break;
		case 'memory_peak_usage':
			$status = memory_get_peak_usage();

			break;
		case 'connections_open':
			$status = __sizeof($rrdp_ipc_sockets);

			break;
	}

	return $status;
}

/**
 * Parses a human-readable size string (e.g. "512M", "2G") such as php.ini's
 * memory_limit into a byte count.
 *
 * @param string $val
 *
 * @return int
 */
function rrdp_system__convert2bytes($val) {
	preg_match('/^\s*([0-9.]+)\s*([KMGTPE])B?\s*$/i', $val, $matches);
	$num = (float)$matches[1];

	// Each unit is a further factor of 1024 above the previous one.
	$exponent = [
			'K' => 1,
			'M' => 2,
			'G' => 3,
			'T' => 4,
			'P' => 5,
			'E' => 6,
	];

	for ($i = 0; $i < $exponent[strtoupper($matches[2])]; $i++) {
		$num = $num * 1024;
	}

	return intval($num);
}

/**
 * Records a log entry into the in-memory buffered/SNMP logging ring buffers
 * (subject to their configured severity thresholds) and streams it live to any
 * connected admin console with console logging enabled.
 *
 * @param int    $location
 * @param string $msg
 * @param string $category
 * @param int    $severity
 *
 * @return void
 */
function rrdp_system__logging($location, $msg, $category, $severity) {
	global $rrdp_config, $rrdp_admin_clients, $rrdp_admin_sockets, $colors, $rrdp_buffers, $severity_levels;

	if (SYSTEM_LOGGING) {
		// keep an eye on the number of rows we are allowed to keep in memory

		if ($severity < SEVERITY_LEVEL_DEBUG) {
			if ($location === LOGGING_LOCATION_BUFFERED && $rrdp_config['logging_severity_buffered'] && $severity <= $rrdp_config['logging_severity_buffered']) {
				if (!isset($rrdp_buffers['logging_buffered'])) {
					$rrdp_buffers['logging_buffered'] = [];
				}

				if (__count($rrdp_buffers['logging_buffered']) == $rrdp_config['logging_size_buffered']) {
					$drop = array_shift($rrdp_buffers['logging_buffered']);
					unset($drop);
				}
				$rrdp_buffers['logging_buffered'][] = '[' . date(DATE_RFC822) . '] [' . $severity_levels[$severity] . '] [' . $category . '] ' . trim($msg);
			} elseif ($location === LOGGING_LOCATION_SNMP && $rrdp_config['logging_severity_snmp'] && $severity <= $rrdp_config['logging_severity_snmp']) {
				if (!isset($rrdp_buffers['logging_snmp'])) {
					$rrdp_buffers['logging_snmp'] = [];
				}

				if (__count($rrdp_buffers['logging_snmp']) == $rrdp_config['logging_size_snmp']) {
					$drop = array_shift($rrdp_buffers['logging_snmp']);
					unset($drop);
				}
				$rrdp_buffers['logging_snmp'][] = '[' . date(DATE_RFC822) . '] [' . $severity_levels[$severity] . '] [' . $category . '] ' . trim($msg);
			}
		}

		if (__count($rrdp_admin_clients) > 0 && $rrdp_config['logging_severity_console'] > 0) {
			$msg = rrdp_escape_control_chars($msg);

			foreach ($rrdp_admin_clients as $key => $rrdp_admin_client) {
				// live log output can contain client and configuration details, so only privileged sessions receive it
				if (empty($rrdp_admin_client['privileged'])) {
					continue;
				}

				// if ( $rrdp_admin_clients[$key]['logging_severity_console'] && $severity <= $rrdp_admin_clients[$key]['logging_severity_console'] ) {
				//	if ($rrdp_admin_clients[$key]['logging_category_console'] == 'all' || stripos($rrdp_admin_clients[$key]['logging_category_console'], $category) !== false) {
				// write debug message to socket and return default prompt for proviledge mode
				rrdp_system__socket_write($rrdp_admin_sockets[$key], NL . ANSI_RESET . "{$colors[$severity_levels[$severity]]}[" . $category . '] ' . $msg);
				//	}
				// }
			}
		}
	}

	return;
}

/**
 * Applies an admin CLI output filter/pipe (`| i|e|b|I|E|B|exp <pattern>`) to
 * $output, appending a match count, or returns an error message for an
 * unrecognized filter.
 *
 * @param string             $output
 * @param array<int, string> $args
 *
 * @return string
 */
function rrdp_system__filter($output, $args) {
	if (!$output || !$args) {
		return $output;
	}

	if (__count($args) >= 3 && $args[0] == '|' && in_array($args[1], ['i', 'e', 'b', 'I', 'E', 'B', 'exp'], true)) {
		$args[2]     = trim(implode(' ', array_slice($args, 2)), '"\'');
		$output_rows = explode(NL, $output);

		if (!is_array($output_rows)) {
			return $output;
		}
		$total_matches = 0;
		$output        = '';

		foreach ($output_rows as $row_id => $row_value) {
			if ($args[1] == 'i' && stripos($row_value, $args[2]) !== false) {
				$output .= $row_value . NL;
				$total_matches++;
			} elseif ($args[1] == 'e' && stripos($row_value, $args[2]) === false) {
				$output .= $row_value . NL;
				$total_matches++;
			} elseif ($args[1] == 'b' && stripos($row_value, $args[2]) !== false) {
				$output = implode(NL, array_slice($output_rows, $row_id));
				$total_matches++;

				break;
			} elseif ($args[1] == 'I' && strpos($row_value, $args[2]) !== false) {
				$output .= $row_value . NL;
				$total_matches++;
			} elseif ($args[1] == 'E' && strpos($row_value, $args[2]) === false) {
				$output .= $row_value . NL;
				$total_matches++;
			} elseif ($args[1] == 'B' && strpos($row_value, $args[2]) !== false) {
				$output = implode(NL, array_slice($output_rows, $row_id));
				$total_matches++;

				break;
			} elseif ($args[1] == 'exp') {
				$match = @preg_match($args[2], $row_value);

				if ($match === false) {
					return '% Invalid regular expression \'' . $args[2] . '\'' . NL;
				}

				if ($match === 1) {
					$output .= $row_value . NL;
					$total_matches++;
				}
			}
		}
		$output .= NL . 'Matches: ' . $total_matches . NL;

		return $output;
	}

	return '% Unrecognized arguments: \'' . implode(' ', $args) . '\'' . NL;
}

/**
 * Recomputes the effective global console logging severity/category (the
 * highest/broadest setting across all privileged admin sessions) and notifies
 * the replication master/slave child processes of the updated running config.
 *
 * @return void
 */
function rrdp_system__global_console_logging_update() {
	global $rrdp_config, $rrdp_admin_clients, $rrdp_clients, $rrdp_ipc_sockets, $rrdp_repl_master_pid, $rrdp_repl_slave_pid;

	// represent the highest global console logging level being active
	$logging_severity_console = $rrdp_config['logging_severity_terminal'];

	foreach ($rrdp_admin_clients as $rrdp_admin_clients_settings) {
		if ($rrdp_admin_clients_settings['privileged'] === true && $rrdp_admin_clients_settings['logging_severity_console'] > $logging_severity_console) {
			$logging_severity_console = $rrdp_admin_clients_settings['logging_severity_console'];
		}
	}
	$rrdp_config['logging_severity_console'] = $logging_severity_console;

	// represent the summary of global console logging categories being activated
	$logging_category_console = $rrdp_config['logging_category_console'];
	$selected_categories      = [];

	foreach ($rrdp_admin_clients as $rrdp_admin_clients_settings) {
		if ($rrdp_admin_clients_settings['privileged'] === true) {
			if ($rrdp_admin_clients_settings['logging_category_console'] == 'all') {
				$logging_category_console = 'all';
				$selected_categories      = false;

				break;
			} else {
				$categories = explode(',', $rrdp_admin_clients_settings['logging_category_console']);

				if (__count($categories) > 0) {
					foreach ($categories as $category) {
						$selected_categories[$category] = $category;
					}
				}
			}
		}
	}

	if (__count($selected_categories) > 0) {
		if (__count($selected_categories) > 1 && in_array('none', $selected_categories, true)) {
			unset($selected_categories['none']);
		}
		$logging_category_console = implode(',', $selected_categories);
	}
	$rrdp_config['logging_category_console'] = $logging_category_console;

	// replication master and slave processes
	if ($rrdp_repl_master_pid) {
		$key = $rrdp_clients[$rrdp_repl_master_pid]['ipc'];

		if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
			@socket_write($rrdp_ipc_sockets[$key][1], serialize(['type' => 'reload_running_config', 'rrdp_config' => $rrdp_config]) . NL);
		}
	}

	if ($rrdp_repl_slave_pid) {
		$key = $rrdp_clients[$rrdp_repl_slave_pid]['ipc'];

		if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
			@socket_write($rrdp_ipc_sockets[$key][1], serialize(['type' => 'reload_running_config', 'rrdp_config' => $rrdp_config]) . NL);
		}
	}

	return;
}

/**
 * Returns a stable per-connection identifier for a socket/resource, using
 * spl_object_id() on PHP 8's \Socket objects or intval() on legacy resources.
 *
 * @param resource|\Socket $object
 *
 * @return int
 */
function rrdp_system__get_resource_id($object) {
	return (PHP_VERSION_ID >= 80000) ? spl_object_id($object) : intval($object);
}

/**
 * Checks whether $object is a valid socket handle, accounting for sockets
 * being \Socket objects (PHP 8+) rather than resources.
 *
 * @param mixed $object
 *
 * @return bool
 */
function rrdp_system__is_resource($object) {
	return (PHP_VERSION_ID >= 80000) ? is_object($object) : is_resource($object);
}

// ####################################   SYSTEM COMMANDS   ####################################

/**
 * Admin CLI "clear" command: dispatches to the matching rrdp_cmd__clear_*
 * subcommand handler based on the first argument.
 *
 * @param resource|\Socket|string $socket
 * @param array<int, string>      $args
 *
 * @return void
 */
function rrdp_cmd__clear($socket, $args) {
	$arg = array_shift($args);

	if (!is_null($arg)) {
		$rrdp_function = 'rrdp_cmd__clear_' . $arg;

		if (function_exists($rrdp_function)) {
			$rrdp_function($socket, $args);

			return;
		}
	}
	rrdp_system__socket_write($socket, '% Incomplete command. Type "clear ?" for a list of subcommands' . NL);
}

/**
 * Admin CLI "clear counters" command: resets all non-"live" entries in
 * $rrdp_status back to zero.
 *
 * @return void
 */
function rrdp_cmd__clear_counters() {
	global $rrdp_status;

	foreach ($rrdp_status as $variable => $value) {
		if ($value !== 'live') {
			$rrdp_status[$variable] = 0;
		}
	}
	rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Counters have been cleared', 'SYS', SEVERITY_LEVEL_NOTIFICATION);
}

/**
 * Admin CLI "clear logging buffered|snmp" command: empties the selected
 * in-memory logging ring buffer.
 *
 * @param resource|\Socket|string $socket
 * @param array<int, string>      $args
 *
 * @return void
 */
function rrdp_cmd__clear_logging($socket, $args) {
	global $rrdp_buffers;

	$arg = array_shift($args);

	if (!is_null($arg)) {
		switch($arg) {
			case 'buffered':
				$rrdp_buffers['logging_buffered'] = [];
				rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Logging buffer has been cleared', 'SYS', SEVERITY_LEVEL_NOTIFICATION);

				break;
			case 'snmp':
				$rrdp_buffers['logging_snmp'] = [];
				rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Logging SNMP has been cleared', 'SYS', SEVERITY_LEVEL_NOTIFICATION);

				break;
			default:
				rrdp_system__socket_write($socket, '% Unrecognized command' . NL);

				break;
		}
	} else {
		rrdp_system__socket_write($socket, '% Type "clear logging ?" for a list of subcommands' . NL);
	}
}

/**
 * Admin CLI "reset" command: clears the client terminal's screen buffer.
 *
 * @param resource|\Socket|string $socket
 *
 * @return void
 */
function rrdp_cmd__reset($socket) {
	// client would like to regularly clear and reset terminal screen
	rrdp_system__socket_write($socket, ANSI_ERASE_SCREEN . ANSI_ERASE_BUFFER . ANSI_POS_TOP_LEFT);
}

/**
 * Admin CLI "enable" command: promotes the calling (localhost-only) admin
 * session to privileged mode, after verifying the enable password if one is
 * configured.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__enable($socket, $args) {
	global $rrdp_admin_clients, $rrdp_config;
	$arg                = array_shift($args);
	$socket_resource_id = rrdp_system__get_resource_id($socket);

	// fail closed when no enable password has been configured
	$invalid = true;

	if (!empty($rrdp_config['enable_password']) && !is_null($arg)) {
		$invalid = !password_verify($arg, $rrdp_config['enable_password']);
	}

	if (!$invalid) {
		$rrdp_admin_clients[$socket_resource_id]['enable_failures'] = 0;

		// only a local connected user is allowed to switch to enhanced mode
		if (in_array($rrdp_admin_clients[$socket_resource_id]['ip'], ['127.0.0.1', 'localhost', '::1', '::ffff:127.0.0.1'], true)) {
			$rrdp_admin_clients[$socket_resource_id]['privileged'] = true;
			rrdp_system__global_console_logging_update();
		} else {
			rrdp_system__socket_write($socket, '% Privileged mode is restricted to localhost only' . NL);
		}
	} else {
		$failures                                                   = ($rrdp_admin_clients[$socket_resource_id]['enable_failures'] ?? 0) + 1;
		$rrdp_admin_clients[$socket_resource_id]['enable_failures'] = $failures;

		rrdp_system__logging(LOGGING_LOCATION_BUFFERED, 'Admin session #' . $socket_resource_id . ' failed to enter privileged mode', 'SYS', SEVERITY_LEVEL_WARNING);
		rrdp_system__socket_write($socket, '% Invalid privileged mode password passed' . NL);

		if ($failures >= RRDP_MAX_ENABLE_FAILURES) {
			rrdp_system__socket_write($socket, '% Too many failed attempts' . NL);
			rrdp_cmd__quit($socket, []);
		}
	}
}

/**
 * Admin CLI "disable" command: returns the calling admin session to
 * unprivileged mode.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__disable($socket, $args) {
	global $rrdp_admin_clients;

	if (!$args) {
		$socket_resource_id = rrdp_system__get_resource_id($socket);
		// client would like to return to unprivileged mode
		$rrdp_admin_clients[$socket_resource_id]['privileged'] = false;
		rrdp_system__global_console_logging_update();

		return;
	}
	// permission denied
	rrdp_system__socket_write($socket, '% Unrecognized command' . NL);
}

/**
 * Admin CLI "quit" command: drops back to unprivileged mode and closes the
 * calling admin connection.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__quit($socket, $args) {
	global $rrdp_admin_clients, $rrdp_admin_sockets;

	// ignore arguments
	$socket_resource_id = rrdp_system__get_resource_id($socket);

	// leave privileged mode if enabled
	rrdp_cmd__disable($socket, $args);

	// update global console logging level
	rrdp_system__global_console_logging_update();

	// goodbye message - forces terminal color reset
	rrdp_system__socket_write($socket, 'Bye!' . NL);

	// client would like to regularly close the connection
	socket_shutdown($rrdp_admin_clients[$socket_resource_id]['socket'], 2);
	socket_close($rrdp_admin_clients[$socket_resource_id]['socket']);
	unset($rrdp_admin_clients[$socket_resource_id]);
	unset($rrdp_admin_sockets[$socket_resource_id]);
}

/**
 * Admin CLI "shutdown" command (also invoked directly with $socket ===
 * 'SIGTERM' from the signal handler): gracefully stops accepting new clients,
 * stops RRDCached, terminates all child processes, closes every socket, and
 * exits the process.
 *
 * @param resource|\Socket|string  $socket
 * @param array<int, string>|false $args
 *
 * @return void
 */
function rrdp_cmd__shutdown($socket, $args) {
	global $rrdp_clients, $rrdp_admin_clients, $rrdp_ipc_sockets, $rrdp_client, $rrdp_admin, $rrdcached_pid, $microtime_start, $rrdp_process_types, $systemd, $unixAdminServer;

	if (!$args) {
		$socket_resource_id = $socket === 'SIGTERM' ? null : rrdp_system__get_resource_id($socket);

		if ($socket === 'SIGTERM' || (isset($rrdp_admin_clients[$socket_resource_id]) && $rrdp_admin_clients[$socket_resource_id]['privileged'] === true)) {
			$microtime_start = microtime(true);

			if ($systemd === false) {
				fwrite(STDOUT, ANSI_ERASE_SCREEN . ANSI_POS_TOP_LEFT . ANSI_BOLD . ANSI_YELLOW_FG . ANSI_BLUE_BG . '   RRDtool Proxy Server Shutdown                                                 ' . ANSI_RESET . NL);
			}

			// stop accepting client updates
			socket_close($rrdp_client);
			rrd_system__system_boolean_message('close: Client socket', true, false);

			// stop RRDCached daemon after flushing all updates out to disk
			if ($rrdcached_pid) {
				rrd_system__system_boolean_message(' stop: RRDCached daemon', true, false);
				posix_kill($rrdcached_pid, SIGUSR1);

				while (1) {
					$child_status = pcntl_waitpid($rrdcached_pid, $status);

					if ($child_status == -1 || $child_status > 0) {
						rrd_system__system_boolean_message(" stop: [PID:$rrdcached_pid] RRDCached daemon stopped", 1, false);

						break;
					} else {
						sleep(1);
					}
				}
			}

			/* shutdown Replicator:
			 * Stop triggering incremental synchronization while we are waiting for other proxies picking up outstanding DIFFs.
			 * We have to ensure that other nodes are up-to-date before we leave the cluster temporarily.
			 *
			 * BUT we are forced to shutdown, so we have to shutdown asap.
			 * */
			foreach ($rrdp_clients as $child_pid => $client) {
				if ($socket === 'SIGTERM') {
					posix_kill($child_pid, SIGTERM);
				} else {
					$key = $rrdp_clients[$child_pid]['ipc'];

					if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
						posix_kill($child_pid, SIGTERM);
						@socket_write($rrdp_ipc_sockets[$key][1], serialize(['type' => 'shutdown']) . NL);
					}
				}

				$child_status = pcntl_waitpid($child_pid, $status);

				if ($child_status == -1 || $child_status > 0) {
					unset($rrdp_clients[$child_pid]);

					rrd_system__system_boolean_message(" stop: [PID:$child_pid] " . $rrdp_process_types[$client['type']] . ' stopped', 1, false);
				} else {
					posix_kill($child_pid, SIGTERM);
				}
			}

			socket_close($rrdp_admin);
			rrd_system__system_boolean_message('close: Service socket', true, false);

			if ($unixAdminServer instanceof UnixAdminServer) {
				$unixAdminServer->close();
				rrd_system__system_boolean_message('close: Unix admin socket', true, false);
			}

			foreach ($rrdp_admin_clients as $index => $rrdp_admin_client) {
				if ($socket === 'SIGTERM') {
					@socket_write($rrdp_admin_client['socket'], 'SIGTERM received. Proxy server is shutting down.' . NL);
				} elseif ($index != $socket_resource_id) {
					@socket_write($rrdp_admin_client['socket'], 'SHUTDOWN command received by admin instance #' . $socket_resource_id . '. Proxy server is shutting down.' . NL);
				}
				@socket_close($rrdp_admin_client['socket']);
				rrd_system__system_boolean_message(' stop: [SOCKET:' . rrdp_system__get_resource_id($rrdp_admin_client['socket']) . '] Service connection closed', 1, false);
			}

			if ($systemd === false) {
				fwrite(STDOUT, NL . rrdp_get_cacti_proxy_logo() . NL . NL . '  Bye! :)' . NL . NL . '________________________________________________________________________________' . NL);
			}
			exit;
		}
	}

	rrdp_system__socket_write($socket, '% Unrecognized command' . NL);
}

/**
 * Admin CLI "?"/"list" command: prints the available subcommands (and their
 * help text) for the current privilege level, or for a specific command's `?`
 * subtree when $root is given.
 *
 * @param resource|\Socket           $socket
 * @param array<int, string>|false   $args
 * @param array<string, mixed>|false $root
 *
 * @return void
 */
function rrdp_cmd__list($socket, $args = false, $root = false) {
	global $rrdp_admin_clients, $rrdp_help_messages;

	if (!$root) {
		$socket_resource_id = rrdp_system__get_resource_id($socket);
		$output             = '';

		foreach ($rrdp_help_messages['?'][intval($rrdp_admin_clients[$socket_resource_id]['privileged'])] as $cmd => $description) {
			$output .= sprintf('  %-15s %s' . NL, $cmd, (is_array($description) ? $description['info'] : $description));
		}
		$output .= NL;
		rrdp_system__socket_write($socket, rrdp_system__filter($output, $args));
	} else {
		$output = '';

		foreach ($root['?'] as $cmd => $description) {
			$output .= sprintf('  %-15s %s' . NL, $cmd, (is_array($description) ? $description['info'] : $description));
		}
		$output .= NL;
		rrdp_system__socket_write($socket, rrdp_system__filter($output, $args));
	}
}

/**
 * Admin CLI "show" command: dispatches to the appropriate report (threads,
 * processes, counters, variables, clients, cluster, rsa, version, logging, or
 * msr) and writes the (optionally filtered) output back to the socket.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__show($socket, $args) {
	global $rrdp_admin_clients, $rrdp_config, $rrdp_status, $rrdp_clients, $rrdp_process_types, $rrdp_help_messages;

	$arg = array_shift($args);

	if (!is_null($arg)) {
		$output = false;

		// only allow the subcommands listed for the session's privilege level
		$socket_resource_id = rrdp_system__get_resource_id($socket);
		$privileged         = !empty($rrdp_admin_clients[$socket_resource_id]['privileged']);
		$allowed            = $rrdp_help_messages['?'][$privileged ? 1 : 0]['show']['?'] ?? [];

		if (!isset($allowed[$arg])) {
			rrdp_system__socket_write($socket, '% Unrecognized argument' . NL);

			return;
		}

		switch ($arg) {
			case 'threads':
				$output = NL . sprintf(' %-10s %-15s %-3s' . NL, 'ID', 'IP', 'Privileged Mode');

				foreach ($rrdp_admin_clients as $socket_resource_id => $client) {
					$output .= sprintf(' %-10s %-15s %-3s' . NL, '#' . strval($socket_resource_id), $client['ip'], ($client['privileged'] ? 'yes' : 'no'));
				}

				break;
			case 'processes':
				$output = NL . sprintf(' %-10s %-15s %-20s' . NL, 'PID', 'IP', 'Type');

				foreach ($rrdp_clients as $child_pid => $client) {
					$output .= sprintf(' %-10s %-15s %-20s' . NL, '#' . $child_pid, $client['ip'], $rrdp_process_types[$client['type']]);
				}

				break;
			case 'counters':
				$output = NL . sprintf(' %-35s %-12s ' . NL . NL, 'Variable', 'Value');

				foreach ($rrdp_status as $variable => $value) {
					$output .= sprintf(' %-35s %-12s ' . NL, ucfirst(str_replace('rrdproxyStats', '', $variable)), (($value === 'live') ? rrdp_system__status_live($variable) : $value));
				}

				break;
			case 'variables':
				ksort($rrdp_config);
				$output = NL . sprintf(' %-35s %s ' . NL . NL, 'Name', 'Value');

				foreach ($rrdp_config as $variable => $value) {
					if ($variable == 'encryption' || $variable == 'enable_password') {
						continue;
					}
					$output .= sprintf(' %-35s %s ' . NL, str_replace('rrdproxyAppl', '', $variable), is_array($value) ? implode(', ', $value) : (($value === false || $value === null) ? 'disabled' : $value));
				}

				break;
			case 'clients':
				$output = NL . sprintf(' %-35s %-12s ' . NL . NL, 'IP Address', 'Fingerprint');

				foreach ($rrdp_config['remote_clients'] as $ip => $fingerprint) {
					$output .= sprintf(' %-35s %s ' . NL, $ip, $fingerprint);
				}

				break;
			case 'cluster':
				$output = NL . sprintf(' %-35s %-6s %-12s ' . NL . NL, 'IP Address', 'Port', 'Fingerprint');

				foreach ($rrdp_config['remote_proxies'] as $ip => $peer) {
					$output .= sprintf(' %-35s %-6s %-12s ' . NL, $ip, $peer['port'], $peer['fingerprint']);
				}

				break;
			case 'rsa':
				$arg_second = array_shift($args);

				if ($arg_second == 'publickey') {
					$output = NL . sprintf(' %-35s %-12s ' . NL . NL, 'Variable', 'Value');
					$output .= sprintf(' %-35s %s ' . NL, 'Public Key', str_replace(NL, NL . '                                     ', $rrdp_config['encryption']['public_key']));
					$output .= sprintf(' %-35s %s ' . NL, 'Fingerprint', $rrdp_config['encryption']['public_key_fingerprint']);
				} else {
					rrdp_system__socket_write($socket, '% Incomplete command. Type "show rsa ?" for a list of subcommands' . NL);

					return;
				}

				break;
			case 'version':
				$output = rrdp_cmd__show_version();

				break;
			case 'logging':
				$output = rrdp_cmd__show_logging(array_shift($args));

				break;
			case 'msr':
				$output = rrdp_cmd__show_msr(array_shift($args));

				break;
		}

		rrdp_system__socket_write($socket, ((!$output) ? '% Unrecognized argument' . NL : rrdp_system__filter($output, $args) . NL));
	} else {
		rrdp_system__socket_write($socket, '% Incomplete command. Type "show ?" for a list of subcommands' . NL);
	}

	return;
}

/**
 * Builds the report text for "show logging buffered|snmp": the current
 * contents of the selected in-memory logging ring buffer.
 *
 * @param string|false $arg
 *
 * @return string
 */
function rrdp_cmd__show_logging($arg) {
	global $rrdp_buffers;

	$output = NL;

	if ($arg) {
		switch($arg) {
			case 'buffered':
			case 'snmp':
				if (__sizeof($rrdp_buffers['logging_' . $arg]) > 0) {
					foreach ($rrdp_buffers['logging_' . $arg] as $index => $row) {
						$output .= $row . NL;
					}
				} else {
					$output = 'no entries found' . NL;
				}

				break;
			default:
				$output = '% Unrecognized command' . $arg . NL;

				break;
		}
	} else {
		$output = '% Type "show ?" for a list of subcommands' . NL;
	}

	return $output;
}

/**
 * Builds the report text for "show msr buffer|health|status": the pending
 * multi-server-replication command buffer, keyed by timeframe.
 *
 * @param string|false $arg
 *
 * @return string
 */
function rrdp_cmd__show_msr($arg) {
	global $rrdp_msr_buffer;

	$output = NL;

	if (isset($arg)) {
		switch($arg) {
			case 'buffer':
				if (__sizeof($rrdp_msr_buffer) > 0) {
					foreach ($rrdp_msr_buffer as $timeframe => $msr_commands) {
						$output .= "$timeframe:" . NL;

						foreach ($msr_commands as $timestamp => $msr_command) {
							$output .= sprintf(' %-25s %s ' . NL, $timestamp, $msr_command);
						}
					}
				} else {
					$output .= 'no entries found' . NL;
				}

				break;
			default:
				$output = '% Unrecognized command' . $arg . NL;

				break;
		}
	} else {
		$output = '% Type "show msr ?" for a list of subcommands' . NL;
	}

	return $output;
}

/**
 * Builds the "show version" report: banner/logo, version, uptime, memory
 * usage, RSA fingerprint, running process IDs, and listening sockets (a
 * condensed socket-only summary is returned when $systemd is true).
 *
 * @param bool $systemd
 *
 * @return string
 */
function rrdp_cmd__show_version($systemd = false) {
	global $rrdp_config, $rrdp_clients, $rrdp_repl_master_pid, $rrdp_repl_slave_pid;

	$runtime = microtime(true) - $rrdp_config['start'];
	$days    = floor($runtime / 86400);
	$hours   = floor(($runtime - $days * 86400) / 3600);
	$minutes = floor(($runtime - $days * 86400 - $hours * 3600) / 60);
	$seconds = floor($runtime - $days * 86400 - $hours * 3600 - $minutes * 60);

	$memory_limit = rrdp_system__convert2bytes(ini_get('memory_limit'));
	$memory_used  = memory_get_usage();
	$memory_usage = round(($memory_used / $memory_limit) * 100, 8);

	$rrdp_address = (($rrdp_config['address'] != '0.0.0.0' & $rrdp_config['address'] != '::') ? $rrdp_config['address'] : 'any');

	$sockets = ' Open Sockets: '
			. NL . sprintf(' Administration: [ %-20s :%-5s ]', 'localhost', $rrdp_config['port_admin'])
			. NL . sprintf(' Clients:        [ %-20s :%-5s ]', $rrdp_address, $rrdp_config['port_client']);

	if ($systemd === false) {
		$output = rrdp_get_cacti_proxy_logo()
				. NL . ' RRDtool Proxy Server v' . RRDP_VERSION
				. NL . ' ' . COPYRIGHT_YEARS
				. NL . " {$rrdp_config['name']} uptime is $days days, $hours hours, $minutes minutes, $seconds seconds"
				. NL . ' Server IP ' . gethostbyname(php_uname('n'))
				. NL . ' Memory usage ' . $memory_usage . ' % (' . $memory_used . ' of ' . $memory_limit . ' bytes)'
				. NL . ' Fingerprint ' . $rrdp_config['encryption']['public_key_fingerprint']
				. NL . ' Processes: rrdp (' . posix_getpid() . ')'
				. NL . "              |_ replication master ($rrdp_repl_master_pid)"
				. NL . "              |_ replication slave  ($rrdp_repl_slave_pid)"
				. NL
				. NL . ' Session usage (' . __sizeof($rrdp_clients) . '/' . $rrdp_config['max_cnn'] . ')'
				. NL
				. NL . $sockets
				. NL;
	} else {
		$output = $sockets;
	}

	return $output;
}

/**
 * Admin CLI "debug <process> on|off" command: toggles verbose debug logging
 * for a given process (forwarding the toggle to the replicator over IPC when
 * applicable) once no other admin session still needs it enabled.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__debug($socket, $args) {
	global $rrdp_replicator_pid, $rrdp_admin_clients, $rrdp_help_messages, $rrdp_config, $rrdp_clients, $rrdp_ipc_sockets;

	if (__sizeof($args) == 2) {
		$socket_resource_id = rrdp_system__get_resource_id($socket);

		if (isset($rrdp_help_messages['debug']['?'][intval($rrdp_admin_clients[$socket_resource_id]['privileged'])][$args[0]])) {
			$process = $args[0];

			switch($args[1]) {
				case 'on':
					$rrdp_admin_clients[$socket_resource_id]['debug'][$process] = true;
					$original_state                                             = isset($rrdp_config['debug'][$process]) && $rrdp_config['debug'][$process] === true;
					$rrdp_config['debug'][$process]                             = true;

					if ($process == 'replicator') {
						if ($rrdp_replicator_pid) {
							$key = $rrdp_clients[$rrdp_replicator_pid]['ipc'];

							if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
								@socket_write($rrdp_ipc_sockets[$key][1], 'debug_on' . NL);
							}
						}
					}

					if ($original_state === false) {
						rrdp_system__socket_write($socket, "GLOBAL DEBUG mode for $process process started." . NL);
					}

					break;
				case 'off':
					unset($rrdp_admin_clients[$socket_resource_id]['debug'][$process]);
					$original_state = isset($rrdp_config['debug'][$process]) && $rrdp_config['debug'][$process] === true;

					$debug_sessions_running = false;

					foreach ($rrdp_admin_clients as $rrdp_admin_client) {
						if (isset($rrdp_admin_client['debug'][$process])) {
							$debug_sessions_running = true;

							break;
						}
					}

					if ($process == 'replicator') {
						if ($rrdp_replicator_pid) {
							$key = $rrdp_clients[$rrdp_replicator_pid]['ipc'];

							if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
								@socket_write($rrdp_ipc_sockets[$key][1], 'debug_off' . NL);
							}
						}
					}

					if ($original_state === true && $debug_sessions_running === false) {
						$rrdp_config['debug'][$process] = false;
						rrdp_system__socket_write($socket, "GLOBAL DEBUG mode for $process process stopped." . NL);
					}

					break;
				default:
					print $args[1];
					rrdp_system__socket_write($socket, '% Unrecognized command' . NL);

					break;
			}
		} else {
			rrdp_system__socket_write($socket, '% Unrecognized command' . NL);
		}
	} else {
		rrdp_system__socket_write($socket, '% Unrecognized command' . NL);
	}
}

/**
 * Admin CLI "set" command: dispatches to the matching rrdp_cmd__set_*
 * subcommand handler based on the first argument.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__set($socket, $args) {
	$arg = array_shift($args);

	if (!is_null($arg)) {
		$rrdp_function = 'rrdp_cmd__set_' . $arg;

		if (function_exists($rrdp_function)) {
			$rrdp_function($socket, $args);

			return;
		}
	}
	rrdp_system__socket_write($socket, '% Incomplete command. Type "set ?" for a list of subcommands' . NL);
}

/**
 * Admin CLI "set cluster add|remove|update" command: validates and persists a
 * registered peer's IP/port/fingerprint to ./include/proxies, creates its MSR
 * data subfolder, and notifies the replication master/slave of the change.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__set_cluster($socket, $args) {
	global $rrdp_config, $rrdp_clients, $rrdp_repl_master_pid, $rrdp_repl_slave_pid, $rrdp_ipc_sockets;

	$arg = array_shift($args);

	if (!is_null($arg)) {
		switch($arg) {
			case 'add':
				if (__sizeof($args) == 3) {
					// Verify IP address
					if (filter_var($args[0], FILTER_VALIDATE_IP) === false) {
						rrdp_system__socket_write($socket, '% Invalid IP address' . NL);

						break;
					}

					if (filter_var($args[1], FILTER_VALIDATE_REGEXP, ['options' => ['regexp' => '/^$|^(102[4-9]|10[3-9]\d|1[1-9]\d{2}|[2-9]\d{3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])$/']]) === false) {
						rrdp_system__socket_write($socket, '% Invalid PORT. Range: [1024-65535]' . NL);

						break;
					}

					if (filter_var($args[2], FILTER_VALIDATE_REGEXP, ['options' => ['regexp' => '/^([a-z0-9]{2}:){15}([a-z0-9]{2})$/']]) === false) {
						rrdp_system__socket_write($socket, '% Invalid Fingerprint [expected: xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx]' . NL);

						break;
					}

					// if the server IP has already been defined, then we overwrite its settings
					$rrdp_config['remote_proxies'][$args[0]] = ['port' => $args[1], 'fingerprint' => $args[2]];

					// update local list of servers
					rrdp_write_secure_file('./include/proxies', '<?php $rrdp_remote_proxies = ' . var_export($rrdp_config['remote_proxies'], true) . ';');

					// create a new subfolder for this peer (if not already existing) to support data replication
					if (!is_dir('./msr/' . $args[0])) {
						mkdir('./msr/' . $args[0]);
					}

					// inform replication processes
					$key = $rrdp_clients[$rrdp_repl_master_pid]['ipc'];

					if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
						@socket_write($rrdp_ipc_sockets[$key][1], serialize(['type' => 'reload_proxy_list']) . NL);
					}
					$key = $rrdp_clients[$rrdp_repl_slave_pid]['ipc'];

					if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
						@socket_write($rrdp_ipc_sockets[$key][1], serialize(['type' => 'reload_proxy_list']) . NL);
					}
				} else {
					rrdp_system__socket_write($socket, '% set cluster add <IP> <Port> <Fingerprint>' . NL);
				}

				break;
			case 'remove':
				if (isset($args[0])) {
					if (isset($rrdp_config['remote_proxies'][$args[0]])) {
						unset($rrdp_config['remote_proxies'][$args[0]]);
						// update local list of clients
						rrdp_write_secure_file('./include/proxies', '<?php $rrdp_remote_proxies = ' . var_export($rrdp_config['remote_proxies'], true) . ';');

						// inform replication processes
						$key = $rrdp_clients[$rrdp_repl_master_pid]['ipc'];

						if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
							@socket_write($rrdp_ipc_sockets[$key][1], serialize(['type' => 'reload_proxy_list']) . NL);
						}
						$key = $rrdp_clients[$rrdp_repl_slave_pid]['ipc'];

						if (isset($rrdp_ipc_sockets[$key]) && rrdp_system__is_resource($rrdp_ipc_sockets[$key][1])) {
							@socket_write($rrdp_ipc_sockets[$key][1], serialize(['type' => 'reload_proxy_list']) . NL);
						}

						// destroy replication data
						if (is_dir('./msr/' . $args[0])) {
							$files = array_diff(scandir('./msr/' . $args[0]), ['.', '..']);

							foreach ($files as $file) {
								unlink('./msr/' . $args[0] . '/' . $file);
							}
							rmdir('./msr/' . $args[0]);
						}
					} else {
						rrdp_system__socket_write($socket, '% Unknown server IP address' . NL);
					}
				} else {
					rrdp_system__socket_write($socket, '% set server remove <IPv4|IPv6>' . NL);
				}

				break;
			case 'update':
				rrdp_system__socket_write($socket, '% Peer updates are unavailable while replication is disabled.' . NL);

				break;
			default:
				rrdp_system__socket_write($socket, '% Unrecognized command' . NL);

				break;
		}
	} else {
		rrdp_system__socket_write($socket, '% Type "set cluster ?" for a list of subcommands' . NL);
	}

	return;
}

/**
 * Admin CLI "set client add|remove" command: validates and persists a trusted
 * client's IP/fingerprint to ./include/clients.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__set_client($socket, $args) {
	global $rrdp_config;

	$action  = array_shift($args);
	$clients = $rrdp_config['remote_clients'];

	switch ($action) {
		case 'add':
			if (!isset($args[0], $args[1])) {
				rrdp_system__socket_write($socket, '% set client add <IP> <Fingerprint>' . NL);

				return;
			}

			if (filter_var($args[0], FILTER_VALIDATE_IP) === false) {
				rrdp_system__socket_write($socket, '% Invalid IP address' . NL);

				return;
			}

			if (!preg_match('/^([a-z0-9]{2}:){15}[a-z0-9]{2}$/D', $args[1])) {
				rrdp_system__socket_write($socket, '% Invalid Fingerprint [expected: xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx]' . NL);

				return;
			}

			$clients[$args[0]] = $args[1];

			break;
		case 'remove':
			if (!isset($args[0])) {
				rrdp_system__socket_write($socket, '% set client remove <IPv4|IPv6>' . NL);

				return;
			}

			if (!isset($clients[$args[0]])) {
				rrdp_system__socket_write($socket, '% Unknown client IP address' . NL);

				return;
			}

			unset($clients[$args[0]]);

			break;
		default:
			$message = $action === null ? '% Type "set client ?" for a list of subcommands' : '% Unrecognized command';
			rrdp_system__socket_write($socket, $message . NL);

			return;
	}

	if (!rrdp_save_client_registry('./include/clients', $rrdp_config['remote_clients'], $clients)) {
		rrdp_system__socket_write($socket, '% Unable to save client configuration' . NL);

		return;
	}

	rrdp_cmd__show($socket, ['clients']);
}

/**
 * Admin CLI "set rsa keys" command: generates and atomically writes a new RSA
 * key pair, refreshing the running config's key material and fingerprint.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__set_rsa($socket, $args) {
	global $rrdp_config;

	$arg = array_shift($args);

	if (!is_null($arg)) {
		switch($arg) {
			case 'keys':
				$private = RSA::createKey(2048);
				$public  = $private->getPublicKey();

				if (!rrdp_write_key_pair('./include/public.key', (string) $public, './include/private.key', (string) $private)) {
					rrdp_system__socket_write($socket, '% Unable to write new RSA key pair' . NL);

					break;
				}

				$rrdp_config['encryption']['public_key']  = (string) $public;
				$rrdp_config['encryption']['private_key'] = (string) $private;

				$public_key                                          = RSA::loadPublicKey($rrdp_config['encryption']['public_key']);
				$rrdp_config['encryption']['public_key_fingerprint'] = $public_key->getFingerprint('md5');

				rrdp_cmd__show($socket, [ 0=>'rsa', 1=>'publickey']);

				break;
			default:
				rrdp_system__socket_write($socket, '% Unrecognized command' . NL);

				break;
		}
	} else {
		rrdp_system__socket_write($socket, '% Type "set rsa ?" for a list of subcommands' . NL);
	}

	return;
}

/**
 * Admin CLI "set logging buffered|snmp|terminal|console" command: updates the
 * global or per-session logging severity/category thresholds.
 *
 * @param resource|\Socket   $socket
 * @param array<int, string> $args
 *
 * @return void
 */
function rrdp_cmd__set_logging($socket, $args) {
	global $rrdp_config, $rrdp_admin_clients, $logging_categories;

	$socket_resource_id = rrdp_system__get_resource_id($socket);

	$arg = array_shift($args);

	if (!is_null($arg)) {
		switch($arg) {
			case 'buffered':
			case 'snmp':
				$level = array_shift($args);

				if (is_numeric($level) && in_array($level, range(0,7), true)) {
					$rrdp_config['logging_severity_' . $arg] = $level;
					// TODO update config file
				} else {
					rrdp_system__socket_write($socket, '% Type "set logging ' . $arg . ' ?" for a list of arguments' . NL);
				}

				break;
			case 'terminal':
			case 'console':
				$argument = array_shift($args);

				if ($argument == 'level') {
					$level = array_shift($args);

					if (is_numeric($level) && in_array($level, (($arg == 'terminal' | $arg == 'console') ? range(0,8) : range(0,7)), true)) {
						if ($arg == 'console') {
							$rrdp_admin_clients[$socket_resource_id]['logging_severity_console'] = $level;
							rrdp_system__global_console_logging_update();
						} else {
							$rrdp_config['logging_severity_' . $arg] = $level;
							// TODO update config file
						}
					} else {
						rrdp_system__socket_write($socket, '% Type "set logging ' . $arg . ' level ?" for a list of arguments' . NL);
					}
				} elseif ($argument == 'category') {
					$categories = explode(',', array_shift($args));

					if (__count($categories) > 0) {
						$selected_categories = [];

						foreach ($categories as $category) {
							if ($category == 'none') {
								$selected_categories = 'none';

								break;
							}

							if ($category == 'all') {
								$selected_categories = 'all';

								break;
							}

							if (array_key_exists($category, $logging_categories)) {
								$selected_categories[] = $category;
							} else {
								rrdp_system__socket_write($socket, '% Unrecognized argument' . NL);

								break 2;
							}
						}

						if (is_array($selected_categories)) {
							$selected_categories = implode(',', $selected_categories);
						}

						if ($arg == 'console') {
							$rrdp_admin_clients[$socket_resource_id]['logging_category_console'] = $selected_categories;
							rrdp_system__global_console_logging_update();
						} else {
							$rrdp_config['logging_category_terminal'] = $selected_categories;
							// TODO update config file
						}
					} else {
						rrdp_system__socket_write($socket, '% Type "set logging ' . $arg . ' category ?" for a list of arguments' . NL);
					}
				} else {
					rrdp_system__socket_write($socket, '% Type "set logging ' . $arg . ' ?" for a list of arguments' . NL);
				}

				break;
			default:
				rrdp_system__socket_write($socket, '% Unrecognized command' . NL);

				break;
		}
	} else {
		rrdp_system__socket_write($socket, '% Type "set logging ?" for a list of subcommands' . NL);
	}
}

/**
 * Handle master, slave as well as client processes
 *
 * @param array $ipc_sockets
 * @param int   $type
 * @param bool  $ssock
 * @param bool  $arg1
 *
 * @return int
 */
function handle_child_processes($ipc_sockets, $type, $ssock = false, $arg1 = false) {
	global $__server_listening, $rrdp_status, $rrdcached_pid, $ipc_global_resource_id, $debug_category, $c_pid;

	[$ipc_socket_parent, $ipc_socket_child] = $ipc_sockets;

	$ipc_global_resource_id = rrdp_system__get_resource_id($ipc_socket_child);

	$pid = pcntl_fork();

	if ($pid === -1) {
		// === fork failed ===
		return \Cacti\RrdProxy\Process\ForkErrorHandler::handle(
			$ipc_socket_parent,
			$ipc_socket_child,
			$arg1,
			static function (string $message): void {
				__logging(LOGGING_LOCATION_BUFFERED, $message, 'SYS', SEVERITY_LEVEL_ERROR);
			},
			(int) $type,
		);
	}

	if ($pid === 0) {
		// === child ===
		declare(ticks = 10);

		switch($type) {
			case 1:
				include('./lib/master.php');

				break;
			case 2:
				include('./lib/slave.php');

				break;
			case 3:
				include('./lib/client.php');

				break;
		}

		// install signal handler
		pcntl_signal(SIGHUP,  '__sig_handler');
		pcntl_signal(SIGTERM, '__sig_handler', false);
		pcntl_signal(SIGUSR1, '__sig_handler');
		pcntl_signal(SIGUSR2, '__sig_handler');
		pcntl_async_signals(true);

		set_error_handler('__errorHandler');

		// stop main loop, because we have to reuse the same code base
		$__server_listening = false;

		// free up unused resources
		if (rrdp_system__is_resource($ssock)) {
			socket_close($ssock);
		}
		socket_close($ipc_socket_child);

		// get my own process id
		$c_pid = posix_getpid();

		// return reference message
		__logging(LOGGING_LOCATION_BUFFERED, 'Child Process established', 'SYS', SEVERITY_LEVEL_NOTIFICATION);

		// overwrite array $rrdp_status to do our own calculations
		$rrdp_status = ['type' => 'status', 'bytes_received' => 0, 'bytes_sent' => 0, 'queries_rrdtool_total' => 0, 'queries_rrdtool_valid' => 0, 'queries_rrdtool_invalid' => 0, 'rrd_pipe_broken' => 0, 'status' => 'RUNNING'];

		// handle client parent and child communication
		interact($arg1);

		// send final IPC update message to parent
		socket_write($ipc_socket_parent, serialize($rrdp_status));

		// close client connection if existing
		if (rrdp_system__is_resource($arg1)) {
			socket_shutdown($arg1); // ###check
			socket_close($arg1);
		}

		// shutdown connection to parent
		socket_shutdown($ipc_socket_parent);
		socket_close($ipc_socket_parent);

		// kill the process itself
		exit(0);
	} else {
		// === parent ===

		// free up unused resources
		socket_close($ipc_socket_parent);

		if (rrdp_system__is_resource($arg1)) {
			socket_close($arg1);
		}

		// return child's process identifier
		return $pid;
	}
}

// display_version - displays the version of the RRDproxy
/**
 * Writes the proxy's version banner to STDOUT.
 *
 * @return void
 */
function display_version() {
	$output = RRDP_VERSION_FULL;
	fwrite(STDOUT, $output);
}

// display_help - displays the usage of the RRDproxy
/**
 * Writes the command-line usage/help text (and version banner) to STDOUT.
 *
 * @return void
 */
function display_help() {
	display_version();
	$output = NL . 'Usage: rrdtool-proxy.php [-w|--wizard] [-v|--version] [-h|--help] [-f|--force] [-s|--systemd]' . NL
			. NL . 'Optional:'
			. NL . '    -v --version   - Display the version of RRDtool Proxy Server'
			. NL . '    -h --help      - Display this help'
			. NL . '    -w --wizard    - Start Configuration Wizard'
			. NL . '    -f --force     - Allow multiple proxy instances running on a single server'
			. NL . '    -s --systemd   - Adjust output messages for systemd'
			. NL . NL;
	fwrite(STDOUT, $output);
}

// wizard - starts the wizard for system setup
/**
 * Disables system logging and hands off execution to the interactive setup
 * wizard, which exits the process when finished.
 *
 * @return never
 */
function init_wizard() {
	define('SYSTEM_LOGGING', false);
	include_once('./lib/wizard.php');
	exit;
}

// signal handler
/**
 * Process signal handler: triggers a graceful shutdown on SIGTERM, marks a
 * configuration reload on SIGHUP, and ignores SIGUSR1 and any other signal.
 *
 * @param int $signo
 *
 * @return void
 */
function rrdp_sig_handler($signo) {
	switch ($signo) {
		case SIGTERM:
			rrdp_cmd__shutdown('SIGTERM', false);
			exit;

			break;
		case SIGHUP:
			rrdp_system__reload_flag(true);

			break;
		case SIGUSR1:
			break;
		default:
	}
}

/**
 * Returns the ASCII-art Cacti/RRDtool Proxy banner used in startup, shutdown,
 * and "show version" output.
 *
 * @return string
 */
function rrdp_get_cacti_proxy_logo() {
	return
			NL . '# ' . ANSI_BOLD . ANSI_GREEN_FG . '    ___           _   _  ' . ANSI_RESET . '   __    __    ___     ___                     '
			. NL . '# ' . ANSI_BOLD . ANSI_GREEN_FG . '   / __\__ _  ___| |_(_) ' . ANSI_RESET . '  /__\  /__\  /   \   / _ \_ __ _____  ___   _ '
			. NL . '# ' . ANSI_BOLD . ANSI_GREEN_FG . '  / /  / _` |/ __| __| | ' . ANSI_RESET . ' / \// / \// / /\ /  / /_)/ \'__/ _ \ \/ / | | |'
			. NL . '# ' . ANSI_BOLD . ANSI_GREEN_FG . ' / /__| (_| | (__| |_| | ' . ANSI_RESET . '/ _  \/ _  \/ /_//  / ___/| | | (_) >  <| |_| |'
			. NL . '# ' . ANSI_BOLD . ANSI_GREEN_FG . ' \____/\__,_|\___|\__|_| ' . ANSI_RESET . '\/ \_/\/ \_/___,\'   \/    |_|  \___/_/\_\\___, |'
			. NL . '# ' . ANSI_BOLD . ANSI_GREEN_FG . '                         ' . ANSI_RESET . '                                         |___/ ';
}
