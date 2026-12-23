<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Rrd;

final readonly class RrdExecutionResult {
	public function __construct(
		public RrdExecutionStatus $status,
		public string $resolvedOptions = '',
		public ?string $errorMessage = null,
	) {
	}
}
