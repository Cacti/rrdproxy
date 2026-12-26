<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Admin;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

final readonly class AdminResponse {
	public const int EXIT_OK       = 0;
	public const int EXIT_DEGRADED = 1;
	public const int EXIT_CRITICAL = 2;

	/**
	 * @param array<string, mixed> $data
	 */
	public function __construct(
		public bool $ok,
		public int $exitCode = self::EXIT_OK,
		public array $data = [],
		public ?string $error = null,
	) {
	}

	/**
	 * @param array<string, mixed> $data
	 */
	public static function ok(array $data = [], int $exitCode = self::EXIT_OK): self {
		return new self(true, $exitCode, $data, null);
	}

	/**
	 * @param array<string, mixed> $data
	 */
	public static function error(string $message, int $exitCode = self::EXIT_CRITICAL, array $data = []): self {
		return new self(false, $exitCode, $data, $message);
	}

	public static function fromJson(string $raw): self {
		$trimmed = trim($raw);

		if ($trimmed === '') {
			throw new InvalidArgumentException('Empty admin response payload.');
		}

		try {
			$decoded = json_decode($trimmed, true, 32, JSON_THROW_ON_ERROR);
		} catch (JsonException $e) {
			throw new InvalidArgumentException('Invalid JSON in admin response: ' . $e->getMessage(), 0, $e);
		}

		if (!is_array($decoded) || !isset($decoded['ok']) || !is_bool($decoded['ok'])) {
			throw new InvalidArgumentException('Admin response must contain a boolean "ok" field.');
		}

		if (isset($decoded['exit_code']) && is_int($decoded['exit_code'])) {
			$exitCode = $decoded['exit_code'];
		} else {
			$exitCode = $decoded['ok'] ? self::EXIT_OK : self::EXIT_CRITICAL;
		}

		$rawData = $decoded['data'] ?? [];

		if (!is_array($rawData)) {
			throw new InvalidArgumentException('Admin response "data" field must be an object/array.');
		}

		/** @var array<string, mixed> $data */
		$data = [];

		foreach ($rawData as $key => $value) {
			$data[(string) $key] = $value;
		}

		$error = isset($decoded['error']) && is_string($decoded['error']) ? $decoded['error'] : null;

		return new self($decoded['ok'], $exitCode, $data, $error);
	}

	public function toJson(): string {
		$payload = [
			'ok'        => $this->ok,
			'exit_code' => $this->exitCode,
			'data'      => $this->data,
		];

		if ($this->error !== null) {
			$payload['error'] = $this->error;
		}

		try {
			return json_encode($payload, JSON_THROW_ON_ERROR);
		} catch (JsonException $e) {
			throw new RuntimeException('Failed to encode admin response: ' . $e->getMessage(), 0, $e);
		}
	}
}
