<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Admin;

use RuntimeException;

final class UnixAdminClient {
	public const string DEFAULT_SOCKET_PATH = '/run/rrdproxy/admin.sock';

	public function __construct(
		private readonly string $socketPath = self::DEFAULT_SOCKET_PATH,
		private readonly int $timeoutSeconds = 2,
	) {
	}

	public function send(AdminRequest $request): AdminResponse {
		$socket = @socket_create(AF_UNIX, SOCK_STREAM, 0);
		if ($socket === false) {
			throw new RuntimeException('Failed to create Unix admin socket: ' . socket_strerror(socket_last_error()));
		}

		try {
			@socket_set_option($socket, SOL_SOCKET, SO_RCVTIMEO, ['sec' => $this->timeoutSeconds, 'usec' => 0]);
			@socket_set_option($socket, SOL_SOCKET, SO_SNDTIMEO, ['sec' => $this->timeoutSeconds, 'usec' => 0]);

			if (!@socket_connect($socket, $this->socketPath)) {
				$error = socket_strerror(socket_last_error($socket));
				throw new RuntimeException('Failed to connect to admin socket ' . $this->socketPath . ': ' . $error);
			}

			$payload = $request->toJson() . "\n";
			$length  = strlen($payload);
			$written = 0;

			while ($written < $length) {
				$bytes = @socket_write($socket, substr($payload, $written));
				if ($bytes === false || $bytes === 0) {
					throw new RuntimeException('Failed to write admin request to socket.');
				}

				$written += $bytes;
			}

			$responseBuffer = '';
			while (true) {
				$chunk = @socket_read($socket, 8192);
				if ($chunk === false || $chunk === '') {
					break;
				}

				$responseBuffer .= $chunk;
				if (str_contains($responseBuffer, "\n")) {
					break;
				}
			}

			$trimmed = trim($responseBuffer);
			if ($trimmed === '') {
				throw new RuntimeException('Empty response received from admin socket.');
			}

			return AdminResponse::fromJson($trimmed);
		} finally {
			@socket_close($socket);
		}
	}
}
