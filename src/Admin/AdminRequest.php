<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Admin;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

final readonly class AdminRequest {
	/**
	 * @param array<string, mixed> $args
	 */
	public function __construct(
		public string $command,
		public array $args = [],
	) {
		if (trim($this->command) === '') {
			throw new InvalidArgumentException('Admin command must not be empty.');
		}
	}

	public static function fromJson(string $raw): self {
		$trimmed = trim($raw);

		if ($trimmed === '') {
			throw new InvalidArgumentException('Empty admin request payload.');
		}

		try {
			$decoded = json_decode($trimmed, true, 16, JSON_THROW_ON_ERROR);
		} catch (JsonException $e) {
			throw new InvalidArgumentException('Invalid JSON in admin request: ' . $e->getMessage(), 0, $e);
		}

		if (!is_array($decoded) || !isset($decoded['command']) || !is_string($decoded['command'])) {
			throw new InvalidArgumentException('Admin request must be a JSON object with a string "command" field.');
		}

		$args = $decoded['args'] ?? [];
		if (!is_array($args)) {
			throw new InvalidArgumentException('Admin request "args" field must be an object/array.');
		}

		/** @var array<string, mixed> $typedArgs */
		$typedArgs = [];
		foreach ($args as $key => $value) {
			$typedArgs[(string) $key] = $value;
		}

		return new self(trim($decoded['command']), $typedArgs);
	}

	public function toJson(): string {
		try {
			return json_encode([
				'command' => $this->command,
				'args'    => $this->args,
			], JSON_THROW_ON_ERROR);
		} catch (JsonException $e) {
			throw new RuntimeException('Failed to encode admin request: ' . $e->getMessage(), 0, $e);
		}
	}
}
