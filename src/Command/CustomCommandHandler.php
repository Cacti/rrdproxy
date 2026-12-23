<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Command;

final class CustomCommandHandler {
	/**
	 * @param list<string>                     $allowedEnvVars
	 * @param list<string>                     $allowedCnnParams
	 * @param callable(string): (string|false) $getEnv
	 * @param callable(string): bool           $putEnv
	 */
	public function __construct(
		private readonly array $allowedEnvVars,
		private readonly array $allowedCnnParams,
		private readonly int $maxClientTimeout,
		private readonly string $versionFull,
		private readonly mixed $getEnv,
		private readonly mixed $putEnv,
		private readonly string $rrdOk = 'OK u:0.00',
		private readonly string $rrdError = 'ERROR:',
	) {
	}

	/**
	 * @param array<int|string, mixed> $options
	 */
	public function handle(string $command, array $options): CustomCommandResult {
		$args = array_values(array_map(
			static function (mixed $item): string {
				if (is_string($item)) {
					return $item;
				}

				return is_scalar($item) ? (string) $item : '';
			},
			$options,
		));

		return match ($command) {
			'setenv'  => $this->handleSetEnv($args),
			'getenv'  => $this->handleGetEnv($args),
			'setcnn'  => $this->handleSetCnn($args),
			'version' => $this->handleVersion(),
			default   => CustomCommandResult::unhandled(),
		};
	}

	/**
	 * @param list<string> $args
	 */
	private function handleSetEnv(array $args): CustomCommandResult {
		if (count($args) >= 2 && in_array($args[0], $this->allowedEnvVars, true)) {
			$envVar   = array_shift($args);
			$envValue = str_replace(["\0", "\r", "\n"], '', implode(' ', $args));
			($this->putEnv)($envVar . '=' . $envValue);

			return new CustomCommandResult(
				handled: true,
				response: $this->rrdOk,
				logMessage: $this->rrdOk,
			);
		}

		return new CustomCommandResult(
			handled: true,
			response: $this->rrdError . ' % setenv <name> <value>',
			logMessage: $this->rrdError,
		);
	}

	/**
	 * @param list<string> $args
	 */
	private function handleGetEnv(array $args): CustomCommandResult {
		if (count($args) === 1 && in_array($args[0], $this->allowedEnvVars, true)) {
			$value    = ($this->getEnv)($args[0]);
			$output   = $value === false ? '' : $value;
			$response = $output . "\n" . $this->rrdOk;

			return new CustomCommandResult(
				handled: true,
				response: $response,
				logMessage: $response,
			);
		}

		return new CustomCommandResult(
			handled: true,
			response: $this->rrdError . ' % getenv <name>',
			logMessage: $this->rrdError,
		);
	}

	/**
	 * @param list<string> $args
	 */
	private function handleSetCnn(array $args): CustomCommandResult {
		if (count($args) === 2 && in_array($args[0], $this->allowedCnnParams, true)) {
			if ($args[0] === 'timeout') {
				if (in_array($args[1], ['null', 'off', 'disabled', '-1'], true)) {
					$timeout = $this->maxClientTimeout;

					return new CustomCommandResult(
						handled: true,
						response: '% Timeout ' . $timeout . "s.\n" . $this->rrdOk,
						logMessage: $this->rrdOk,
						newTimeout: $timeout,
					);
				}

				if (is_numeric($args[1])) {
					$timeout = (int) min(abs((float) $args[1]), $this->maxClientTimeout);

					return new CustomCommandResult(
						handled: true,
						response: '% Timeout ' . $timeout . "s.\n" . $this->rrdOk,
						logMessage: $this->rrdOk,
						newTimeout: $timeout,
					);
				}

				return new CustomCommandResult(
					handled: true,
					response: $this->rrdError . ' % Out of range.',
					logMessage: $this->rrdError,
				);
			}
		}

		return new CustomCommandResult(
			handled: true,
			response: $this->rrdError . ' % setcnn <parameter> <value>',
			logMessage: $this->rrdError,
		);
	}

	private function handleVersion(): CustomCommandResult {
		$response = $this->versionFull . "\r\n" . $this->rrdOk;

		return new CustomCommandResult(
			handled: true,
			response: $response,
			logMessage: $response,
		);
	}
}
