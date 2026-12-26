<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Admin;

use InvalidArgumentException;
use RuntimeException;
use Socket;

final class UnixAdminServer {
	private ?Socket $serverSocket = null;

	public function __construct(
		private readonly string $socketPath,
		private readonly AdminCommandRouter $router,
		private readonly PeerCredentialAuthorizer $authorizer,
		private readonly int $socketMode = 0660,
		private readonly ?string $socketGroup = null,
		private readonly int $maxRequestBytes = 65536,
	) {
		if (trim($this->socketPath) === '') {
			throw new InvalidArgumentException('Admin socket path must not be empty.');
		}
	}

	public function start(): void {
		if ($this->serverSocket !== null) {
			return;
		}

		$directory = dirname($this->socketPath);
		if (!is_dir($directory) && !mkdir($directory, 0750, true) && !is_dir($directory)) {
			throw new RuntimeException('Failed to create admin socket directory: ' . $directory);
		}

		if (is_link($this->socketPath) || file_exists($this->socketPath)) {
			if (!@unlink($this->socketPath)) {
				throw new RuntimeException('Failed to remove stale admin socket: ' . $this->socketPath);
			}
		}

		$socket = @socket_create(AF_UNIX, SOCK_STREAM, 0);
		if ($socket === false) {
			throw new RuntimeException('Failed to create Unix admin socket: ' . socket_strerror(socket_last_error()));
		}

		if (!@socket_bind($socket, $this->socketPath)) {
			$error = socket_strerror(socket_last_error($socket));
			socket_close($socket);
			throw new RuntimeException('Failed to bind Unix admin socket: ' . $error);
		}

		if (!@chmod($this->socketPath, $this->socketMode)) {
			socket_close($socket);
			@unlink($this->socketPath);
			throw new RuntimeException('Failed to set permissions on admin socket: ' . $this->socketPath);
		}

		if ($this->socketGroup !== null && $this->socketGroup !== '') {
			@chgrp($this->socketPath, $this->socketGroup);
		}

		if (!@socket_listen($socket, 16)) {
			$error = socket_strerror(socket_last_error($socket));
			socket_close($socket);
			@unlink($this->socketPath);
			throw new RuntimeException('Failed to listen on Unix admin socket: ' . $error);
		}

		socket_set_nonblock($socket);
		$this->serverSocket = $socket;
	}

	public function socket(): ?Socket {
		return $this->serverSocket;
	}

	public function acceptOnce(): bool {
		if ($this->serverSocket === null) {
			return false;
		}

		$client = @socket_accept($this->serverSocket);
		if ($client === false) {
			return false;
		}

		try {
			$this->handleClient($client);
		} finally {
			@socket_close($client);
		}

		return true;
	}

	public function close(): void {
		if ($this->serverSocket !== null) {
			@socket_close($this->serverSocket);
			$this->serverSocket = null;
		}

		if (file_exists($this->socketPath) || is_link($this->socketPath)) {
			@unlink($this->socketPath);
		}
	}

	private function handleClient(Socket $client): void {
		socket_set_block($client);
		@socket_set_option($client, SOL_SOCKET, SO_RCVTIMEO, ['sec' => 2, 'usec' => 0]);
		@socket_set_option($client, SOL_SOCKET, SO_SNDTIMEO, ['sec' => 2, 'usec' => 0]);

		$credentials = $this->readPeerCredentials($client);
		if ($credentials === null || !$this->authorizer->isAuthorized($credentials['uid'], $credentials['gid'])) {
			$this->writeResponse($client, AdminResponse::error('Unauthorized peer credentials.'));

			return;
		}

		$rawLine = $this->readLine($client);
		if ($rawLine === null) {
			$this->writeResponse($client, AdminResponse::error('Empty or oversized admin request.'));

			return;
		}

		try {
			$request  = AdminRequest::fromJson($rawLine);
			$response = $this->router->dispatch($request);
		} catch (InvalidArgumentException $e) {
			$response = AdminResponse::error($e->getMessage());
		}

		$this->writeResponse($client, $response);
	}

	/**
	 * @return array{uid: int, gid: int}|null
	 */
	private function readPeerCredentials(Socket $client): ?array {
		if (!defined('SO_PEERCRED')) {
			return null;
		}

		$option = constant('SO_PEERCRED');
		if (!is_int($option)) {
			return null;
		}

		$credentials = @socket_get_option($client, SOL_SOCKET, $option);
		if (!is_array($credentials)) {
			return null;
		}

		if (!isset($credentials['uid'], $credentials['gid'])) {
			return null;
		}

		if (!is_int($credentials['uid']) || !is_int($credentials['gid'])) {
			return null;
		}

		return [
			'uid' => $credentials['uid'],
			'gid' => $credentials['gid'],
		];
	}

	private function readLine(Socket $client): ?string {
		$buffer = '';

		while (strlen($buffer) < $this->maxRequestBytes) {
			$chunk = @socket_read($client, 4096);
			if ($chunk === false || $chunk === '') {
				break;
			}

			$buffer .= $chunk;
			$newlinePos = strpos($buffer, "\n");
			if ($newlinePos !== false) {
				return substr($buffer, 0, $newlinePos);
			}
		}

		if (strlen($buffer) >= $this->maxRequestBytes) {
			return null;
		}

		$trimmed = trim($buffer);

		return $trimmed === '' ? null : $trimmed;
	}

	private function writeResponse(Socket $client, AdminResponse $response): void {
		$payload = $response->toJson() . "\n";
		$length  = strlen($payload);
		$written = 0;

		while ($written < $length) {
			$bytes = @socket_write($client, substr($payload, $written));
			if ($bytes === false || $bytes === 0) {
				break;
			}

			$written += $bytes;
		}
	}
}
