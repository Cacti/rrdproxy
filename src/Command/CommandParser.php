<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Command;

final class CommandParser {
	/** @var list<string> */
	private const array CONTROL_COMMANDS = ['exit', 'quit', 'shutdown'];

	/**
	 * @param list<string> $rrdtoolCommands
	 * @param list<string> $customCommands
	 */
	public function __construct(
		private readonly array $rrdtoolCommands,
		private readonly array $customCommands,
	) {
	}

	public function parse(string $rawTransaction): ParsedCommand {
		$trimmed = trim($rawTransaction);

		if (str_contains($trimmed, ' ')) {
			[$name, $options] = explode(' ', $trimmed, 2);
		} else {
			$name    = $trimmed;
			$options = '';
		}

		if ($name === '') {
			$name = 'info';
		}

		return new ParsedCommand(
			$name,
			$options,
			$this->categorize($name),
		);
	}

	private function categorize(string $command): CommandCategory {
		if (in_array($command, $this->rrdtoolCommands, true)) {
			return CommandCategory::Rrdtool;
		}

		if (in_array($command, self::CONTROL_COMMANDS, true)) {
			return CommandCategory::Control;
		}

		if (in_array($command, $this->customCommands, true)) {
			return CommandCategory::Custom;
		}

		return CommandCategory::Invalid;
	}
}
