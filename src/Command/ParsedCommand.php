<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Command;

final readonly class ParsedCommand {
	public function __construct(
		public string $name,
		public string $options,
		public CommandCategory $category,
	) {
	}
}
