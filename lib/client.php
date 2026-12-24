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

use phpseclib4\Crypt\RSA;
use Cacti\RrdProxy\Transport\ClientFrameBuffer;
use Cacti\RrdProxy\Transport\FrameLimitExceededException;
use Cacti\RrdProxy\Command\CommandCategory;
use Cacti\RrdProxy\Command\CommandParser;
use Cacti\RrdProxy\Command\RraCommandHandler;
use Cacti\RrdProxy\Command\CustomCommandHandler;
use Cacti\RrdProxy\Rrd\RrdExecutionStatus;
use Cacti\RrdProxy\Rrd\RrdExecutor;

/**
 * Handles a single client connection for its entire lifetime: performs the RSA
 * public-key handshake, then authenticates, decrypts, and dispatches each request
 * (RRDtool commands, custom commands, and removespikes) to its handler, encrypting
 * and writing back every response until the client disconnects or times out.
 *
 * @param resource|\Socket $socket_client
 *
 * @return void
 */
function interact($socket_client) {
	/*
		Clients using the default port are only allowed to talk to RRDtool directly.
		By using IPC this child process will interact with the main process.
	*/
	global $rrdcached_pid, $rrdp_config, $ipc_socket_parent, $rrdtool_cmds, $rrdtool_custom_cmds;
	global $rrdtool_msr_cmds, $rrdp_status, $rrdtool_env_vars, $rrdp_client_cnn_params;
	global $encryption;

	if ($rrdcached_pid) {
		putenv('RRDCACHED_ADDRESS=unix:' . realpath('') . '/run/rrdcached.sock');
	}

	// switch into the rra directory
	chdir($rrdp_config['path_rra']);

	set_time_limit(0);

	$encryption           = true;
	$rrdp_status_backup   = $rrdp_status;
	$client_authenticated = false;
	$client_public_key    = '';
	$end_of_packet        = "_EOP_\r\n";
	$end_of_sequence      = "_EOT_\r\n";

	$tv_sec = $rrdp_config['remote_cnn_timeout'];

	// avoid zombies
	socket_set_option($socket_client,SOL_SOCKET, SO_RCVTIMEO, ['sec'=>600, 'usec'=>0]);
	socket_set_block($socket_client);
	socket_set_block($ipc_socket_parent);

	$real_client_resource_id = rrdp_system__get_resource_id($socket_client);
	$ipc_parent_resource_id  = rrdp_system__get_resource_id($ipc_socket_parent);

	$frame_buffer = new ClientFrameBuffer($end_of_sequence);
	$ipc_input    = '';

	$command_parser = new CommandParser(
		array_values($rrdtool_cmds),
		array_values($rrdtool_custom_cmds),
	);

	$custom_handler = new CustomCommandHandler(
		$rrdtool_env_vars,
		$rrdp_client_cnn_params,
		RRDP_MAX_CLIENT_TIMEOUT,
		RRDP_VERSION_FULL,
		static fn (string $name): string|false => getenv($name),
		static fn (string $assignment): bool => putenv($assignment),
		RRD_OK,
		RRD_ERROR,
	);

	$rra_handler = new RraCommandHandler(
		$rrdp_config['path_rra'] ?? '',
		$rrdp_config['path_rra_archive'] ?? '',
		$rrdp_config['path_rrdtool'],
		$rrdp_config['path_cli'],
		PHP_BINARY,
		static fn (string $path, bool $mustExist = true): string|false => rrdp_resolve_rra_path($path, $mustExist),
		static fn (string $base, string $relative, bool $mustExist = true): string|false => rrdp_resolve_path_within($base, $relative, $mustExist),
		static fn (string $path, string $base): bool => rrdp_path_is_within($path, $base),
		static fn (string $command): string|false|null => shell_exec($command),
		static function (string $rawOptions): array|false {
			$parsed = rrdp_parse_removespikes_options($rawOptions);

			return $parsed === false ? false : array_values($parsed);
		},
		static fn (array $command, array $environment): array|false => rrdp_run_process($command, $environment),
		static fn (): array => getenv(),
		RRD_OK,
		RRD_ERROR,
	);

	$rrd_executor = new RrdExecutor(
		$rrdp_config,
		static fn (string $options): bool => rrdp_command_has_unsafe_framing($options),
		static fn (string $command, string $options): string|false => rrdp_resolve_command_paths($command, $options),
		static fn (array $config): array|false => rrdtool_pipe_init($config),
		static function (string $commandLine, array $pipes, bool $autoCompression) use ($socket_client, &$client_public_key, $end_of_sequence): ?bool {
			$result = rrdtool_pipe_execute(
				$commandLine,
				$pipes,
				$socket_client,
				$client_public_key,
				$autoCompression,
				false,
				$end_of_sequence,
			);

			return match ($result) {
				true    => true,
				null    => null,
				default => false,
			};
		},
		static function (mixed $process): void {
			proc_terminate($process);
			rrdtool_pipe_close($process);
		},
	);

	while (1) {
		// setup clients listening to socket for reading
		$read    = [];
		$read[0] = $socket_client;
		$read[1] = $ipc_socket_parent;

		$ready = socket_select($read, $write, $except, $tv_sec);

		switch ($err = socket_last_error()) {
			case 0:
				socket_clear_error();

				break;
			default:
				__logging(LOGGING_LOCATION_BUFFERED, 'Critical error occurred: ' . $err, 'IPC', SEVERITY_LEVEL_CRITICAL);

				break 2;
		}

		if ($ready > 0) {
			foreach ($read as $read_socket_index => $read_socket) {
				$socket_resource_id = rrdp_system__get_resource_id($read_socket);

				if ($socket_resource_id == $real_client_resource_id) {
					// RRDtool client is talking to us

					// Read once per readiness event so a partial request cannot block parent IPC.
					do {
						$recv = @socket_read($read_socket, 100000, PHP_BINARY_READ);

						if ($recv === false) {
							// timeout
							rrdp_system__socket_write($socket_client, (($client_authenticated) ? encrypt(RRD_ERROR . 'Timeout', $client_public_key) : RRD_ERROR . 'Timeout') . $end_of_sequence);
							__logging(LOGGING_LOCATION_BUFFERED, 'Client connection timeout detected', 'IPC', SEVERITY_LEVEL_WARNING);
							$rrdp_status['status'] = 'CLOSEDOWN_BY_TIMEOUT';

							break 3;
						}

						if ($recv === '') {
							// socket session dropped by client
							__logging(LOGGING_LOCATION_BUFFERED, 'Connection dropped by client', 'IPC', SEVERITY_LEVEL_NOTIFICATION);
							$rrdp_status['status'] = 'CLOSEDOWN_BY_CLIENT_DROP';

							break 3;
						} else {
							$max_input_size = $client_authenticated ? RRDP_MAX_REQUEST_SIZE : RRDP_MAX_KEY_SIZE;

							try {
								$transactions = $frame_buffer->append($recv, $max_input_size);
							} catch (FrameLimitExceededException) {
								rrdp_system__socket_write($socket_client, (($client_authenticated) ? encrypt(RRD_ERROR . ' Request too large', $client_public_key) : RRD_ERROR . ' Request too large') . $end_of_sequence);
								__logging(LOGGING_LOCATION_BUFFERED, 'Client request exceeded the maximum frame size', 'IPC', SEVERITY_LEVEL_WARNING);
								$rrdp_status['status'] = 'CLOSEDOWN_BY_VIOLATION';

								break 3;
							}

							if ($transactions !== []) {
								rrdp_system__count('bytes_received', rrdp_system__calc_bytes($recv));

								foreach ($transactions as $transaction) {
									if (strlen($transaction) > $max_input_size) {
										rrdp_system__socket_write($socket_client, (($client_authenticated) ? encrypt(RRD_ERROR . ' Request too large', $client_public_key) : RRD_ERROR . ' Request too large') . $end_of_sequence);
										__logging(LOGGING_LOCATION_BUFFERED, 'Client request exceeded the maximum frame size', 'IPC', SEVERITY_LEVEL_WARNING);
										$rrdp_status['status'] = 'CLOSEDOWN_BY_VIOLATION';

										break 4;
									}

									if (!$client_authenticated) {
										if (strpos($transaction, '-----BEGIN PUBLIC KEY-----') === false) {
											// authentication failed !!!
											rrdp_system__socket_write($socket_client, 'Authentication failed' . $end_of_sequence);
											__logging(LOGGING_LOCATION_BUFFERED, 'Client Authentication failed by invalid key format', 'IPC', SEVERITY_LEVEL_ERROR);
											$rrdp_status['status'] = 'CLOSEDOWN_BY_CLIENT_AUTH';

											break 4;
										} else {
											$client_public_key = $transaction;
											socket_getpeername($socket_client, $ip);
											$rsa_finger_print = isset($rrdp_config['remote_clients'][$ip]) ? $rrdp_config['remote_clients'][$ip] : 'unknown';

											try {
												$public_key         = RSA::loadPublicKey($client_public_key);
												$client_fingerprint = $public_key->getFingerprint('md5');
											} catch (Throwable $e) {
												$client_fingerprint = false;
											}

											if ($client_fingerprint !== false && hash_equals(strtolower($rsa_finger_print), strtolower($client_fingerprint))) {
												// registered public key has been received
												$client_authenticated = true;
												// send out proxy's public key
												rrdp_system__socket_write($socket_client, $rrdp_config['encryption']['public_key'] . $end_of_sequence);
												__logging(LOGGING_LOCATION_BUFFERED, 'Client Authentication successful', 'IPC', SEVERITY_LEVEL_DEBUG);

												continue;
											} else {
												// authentication failed !!!
												rrdp_system__socket_write($socket_client, 'Authentication failed' . $end_of_sequence);
												__logging(LOGGING_LOCATION_BUFFERED, 'Client Authentication failed by invalid public key', 'IPC', SEVERITY_LEVEL_ERROR);
												$rrdp_status['status'] = 'CLOSEDOWN_BY_CLIENT_AUTH';

												break 4;
											}
										}
									} else {
										$transaction = decrypt($transaction);

										if ($transaction === false) {
											rrdp_system__socket_write($socket_client, 'Decryption error' . $end_of_sequence);
											__logging(LOGGING_LOCATION_BUFFERED, 'Client message decryption failed.', 'IPC', SEVERITY_LEVEL_ERROR);
											$rrdp_status['status'] = 'CLOSEDOWN_BY_DECRYPTION';

											break 4;
										}

										if (strpos($transaction, "\x1f\x8b") === 0) {
											$transaction = gzdecode($transaction, RRDP_MAX_DECOMPRESSED_REQUEST_SIZE);

											if ($transaction === false) {
												rrdp_system__socket_write($socket_client, encrypt(RRD_ERROR . ' Invalid compressed request', $client_public_key) . $end_of_sequence);
												$rrdp_status['status'] = 'CLOSEDOWN_BY_VIOLATION';

												break 4;
											}
										}

										$parsed_cmd  = $command_parser->parse($transaction);
										$cmd         = $parsed_cmd->name;
										$cmd_options = $parsed_cmd->options;

										__logging(LOGGING_LOCATION_BUFFERED, 'REQUEST: ' . $cmd . ' ' . $cmd_options , 'IPC', SEVERITY_LEVEL_DEBUG);

										if ($parsed_cmd->category === CommandCategory::Rrdtool) {
											$exec_result = $rrd_executor->execute($cmd, $cmd_options);

											if ($exec_result->status === RrdExecutionStatus::PipeUnavailable) {
												rrdp_system__count('queries_rrdtool_total');
												rrdp_system__count('rrd_pipe_broken');
												rrdp_system__socket_write($socket_client, encrypt(RRD_ERROR . $exec_result->errorMessage, $client_public_key) . $end_of_sequence);

												continue;
											}

											if ($exec_result->status === RrdExecutionStatus::PipeBroken) {
												rrdp_system__count('queries_rrdtool_total');
												rrdp_system__count('rrd_pipe_broken');
												rrdp_system__socket_write($socket_client, encrypt(RRD_ERROR . $exec_result->errorMessage, $client_public_key) . $end_of_sequence);

												continue;
											}

											if ($exec_result->status === RrdExecutionStatus::Invalid) {
												if ($exec_result->errorMessage !== null) {
													rrdp_system__socket_write($socket_client, encrypt(RRD_ERROR . $exec_result->errorMessage, $client_public_key) . $end_of_sequence);
												} else {
													rrdp_system__count('queries_rrdtool_total');
												}
												rrdp_system__count('queries_rrdtool_invalid');

												continue;
											}

											$cmd_options = $exec_result->resolvedOptions;
											rrdp_system__count('queries_rrdtool_total');
											rrdp_system__count('queries_rrdtool_valid');

											// update local cache by valid RRDtool commands for MSR
											if (__sizeof($rrdp_config['remote_proxies']) > 0 && in_array($cmd, $rrdtool_msr_cmds, true) === true) {
												__logging(LOGGING_LOCATION_BUFFERED, 'MSR: ' . $cmd . ' ' . $cmd_options, 'MSR', SEVERITY_LEVEL_DEBUG);
												[$mtime, $time] = explode(' ', microtime());

												$mtime  = (float) $mtime;
												$time   = (int) $time;
												$offset = $time % 10;
												$block  = $time - $offset + 10;

												$rrdp_status['msr_commands'][$block][$offset + $mtime . '_' . $socket_resource_id] = $cmd . ' ' . $cmd_options;

												if (__sizeof($rrdp_status['msr_commands']) > 1 || $time >= $block) {
													$msr_block = key($rrdp_status['msr_commands']);

													$msr_message['type'] = 'msr';

													$msr_message['msr_commands'][$msr_block] = $rrdp_status['msr_commands'][$msr_block];

													if (@socket_write($ipc_socket_parent, serialize($msr_message) . "\r\n")) {
														unset($rrdp_status['msr_commands'][$msr_block]);
														unset($msr_message);
														$rrdp_status = $rrdp_status_backup;
														usleep(10000);
													}
												}
											}
										} elseif ($parsed_cmd->category === CommandCategory::Control) {
											// client wants to quit on a regular basis
											$rrdp_status['status'] = 'CLOSEDOWN_BY_CLIENT_CMD';

											break 4;
										} elseif ($parsed_cmd->category === CommandCategory::Custom) {
											$rrdp_exec_status = false;
											$options          = rrdp_command_arguments($cmd_options);

											if ($options === false) {
												rrdp_system__socket_write($socket_client, encrypt(RRD_ERROR . ' Invalid command arguments', $client_public_key) . $end_of_sequence);

												continue;
											}

											$custom_result = $custom_handler->handle($cmd, $options);

											if ($custom_result->handled) {
												if ($custom_result->newTimeout !== null) {
													$tv_sec = $custom_result->newTimeout;
												}

												rrdp_system__socket_write($socket_client, encrypt($custom_result->response, $client_public_key) . $end_of_sequence);

												if ($custom_result->logMessage !== null) {
													__logging(LOGGING_LOCATION_BUFFERED, 'RESPONSE: ' . $custom_result->logMessage, 'IPC', SEVERITY_LEVEL_DEBUG);
												}

												continue;
											}

											$custom_result = $custom_handler->handle($cmd, $options);

											if (!$custom_result->handled) {
												$custom_result = $rra_handler->handle($cmd, $options, $cmd_options);
											}

											if ($custom_result->handled) {
												if ($custom_result->newTimeout !== null) {
													$tv_sec = $custom_result->newTimeout;
												}

												rrdp_system__socket_write($socket_client, encrypt($custom_result->response, $client_public_key) . $end_of_sequence);

												if ($custom_result->logMessage !== null) {
													__logging(LOGGING_LOCATION_BUFFERED, 'RESPONSE: ' . $custom_result->logMessage, 'IPC', SEVERITY_LEVEL_DEBUG);
												}

												$rrdp_exec_status = $custom_result->succeeded;
											}

											// update local cache for MSR
											if ($rrdp_exec_status === true) {
												if (in_array($cmd , $rrdtool_msr_cmds, true) === true) {
													[$mtime,$time] = explode(' ',microtime());

													$mtime  = (float) $mtime;
													$time   = (int) $time;
													$offset = $time % 10;
													$block  = $time - $offset + 10;

													$rrdp_status['msr_commands'][$block][$offset + $mtime . '_' . $socket_resource_id] = $cmd . ' ' . $cmd_options;

													if (__sizeof($rrdp_status['msr_commands']) > 1 || $time >= $block) {
														$msr_block = key($rrdp_status['msr_commands']);

														$msr_message['type'] = 'msr';

														$msr_message['msr_commands'][$msr_block] = $rrdp_status['msr_commands'][$msr_block];

														if (@socket_write($ipc_socket_parent, serialize($msr_message) . "\r\n")) {
															unset($rrdp_status['msr_commands'][$msr_block]);
															unset($msr_message);
															$rrdp_status = $rrdp_status_backup;
															usleep(10000);
														}
													}
												}
											}
										} else {
											// kick that client if it does not know how to talk to me
											__logging(LOGGING_LOCATION_BUFFERED, 'Client is using invalid commands.', 'IPC', SEVERITY_LEVEL_ERROR);
											rrdp_system__socket_write($socket_client, encrypt(RRD_ERROR . ' % Invalid input detected', $client_public_key) . $end_of_sequence);

											$rrdp_status['status'] = 'CLOSEDOWN_BY_VIOLATION';

											break 4;
										}
									}
								}

								if ($frame_buffer->hasOversizedPendingFrame($max_input_size)) {
									rrdp_system__socket_write($socket_client, encrypt(RRD_ERROR . ' Request too large', $client_public_key) . $end_of_sequence);
									__logging(LOGGING_LOCATION_BUFFERED, 'Client request exceeded the maximum frame size', 'IPC', SEVERITY_LEVEL_WARNING);
									$rrdp_status['status'] = 'CLOSEDOWN_BY_VIOLATION';

									break 3;
								}
							}
						}
					} while (false);
				} elseif ($socket_resource_id == $ipc_parent_resource_id) {
					$recv = @socket_read($ipc_socket_parent, 8192, PHP_BINARY_READ);

					if ($recv === false || $recv === '') {
						break 2;
					}

					rrdp_system__count('bytes_received', rrdp_system__calc_bytes($recv));
					$ipc_input .= $recv;

					while (($end = strpos($ipc_input, "\n")) !== false) {
						$frame     = substr($ipc_input, 0, $end);
						$ipc_input = substr($ipc_input, $end + 1);
						$status    = @unserialize(trim($frame), ['allowed_classes' => false]);

						if (!is_array($status) || !isset($status['type'])) {
							continue;
						}

						switch ($status['type']) {
							case 'shutdown':
								rrdp_system__socket_write($socket_client, (($client_authenticated) ? encrypt(RRD_ERROR . 'Shutting down ...', $client_public_key) : RRD_ERROR . 'Shutting down ...') . $end_of_sequence);
								socket_close($ipc_socket_parent);
								exit;
							case 'status':
								socket_write($ipc_socket_parent, "running\r\n");

								break;
						}
					}
				}
			}
		} else {
			rrdp_system__socket_write($socket_client, ($client_authenticated ? encrypt(RRD_ERROR . 'Timeout', $client_public_key) : 'Timeout') . $end_of_sequence);
			$rrdp_status['status'] = 'CLOSEDOWN_BY_TIMEOUT';

			break;
		}
	}

	$rrd_executor->close();
}
