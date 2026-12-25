<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Command;

final readonly class CustomCommandResult {
	public function __construct(
		public bool $handled,
		public string $response = '',
		public ?string $logMessage = null,
		public ?int $newTimeout = null,
		public bool $succeeded = false,
	) {
	}

	public static function unhandled(): self {
		return new self(false);
	}
}
