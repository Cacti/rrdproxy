<?php

declare(strict_types=1);

namespace Cacti\RrdProxy\Process;

use Socket;

final class ForkErrorHandler
{
	/**
	 * Handles a failed pcntl_fork() in the master process without terminating the daemon.
	 *
	 * @param callable(string): void|null $logger
	 */
	public static function handle(
		mixed $ipcParent,
		mixed $ipcChild,
		mixed $clientSocket = null,
		?callable $logger = null,
		int $type = 0,
	): int {
		self::closeSocket($ipcParent);
		self::closeSocket($ipcChild);
		self::closeSocket($clientSocket);

		if ($logger !== null) {
			$logger(sprintf('pcntl_fork() failed for process type %d; continuing master loop', $type));
		}

		return -1;
	}

	private static function closeSocket(mixed $socket): void
	{
		if ($socket instanceof Socket) {
			@socket_close($socket);
		}
	}
}