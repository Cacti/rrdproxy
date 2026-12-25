<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Rrd;

final class RrdExecutor {
	/** @var list<string> */
	private const array COMPRESSIBLE_COMMANDS = [
		'xport',
		'fetch',
		'dump',
		'graph',
		'graphv',
		'updatev',
		'info',
	];

	private mixed $process = null;

	/** @var array<int, mixed> */
	private array $pipes = [];

	/**
	 * @param array<string, mixed>                                                          $config
	 * @param callable(string): bool                                                        $hasUnsafeFraming
	 * @param callable(string, string): (string|false)                                      $resolvePaths
	 * @param callable(array<string, mixed>): (array{0: mixed, 1: array<int, mixed>}|false) $initPipe
	 * @param callable(string, array<int, mixed>, bool): ?bool                              $executePipe
	 * @param callable(mixed): void                                                         $closePipe
	 */
	public function __construct(
		private readonly array $config,
		private readonly mixed $hasUnsafeFraming,
		private readonly mixed $resolvePaths,
		private readonly mixed $initPipe,
		private readonly mixed $executePipe,
		private readonly mixed $closePipe,
	) {
	}

	public function execute(string $command, string $options): RrdExecutionResult {
		if (($this->hasUnsafeFraming)($options)) {
			return new RrdExecutionResult(
				RrdExecutionStatus::Invalid,
				errorMessage: ' Unsafe path or command framing',
			);
		}

		$resolvedOptions = ($this->resolvePaths)($command, $options);

		if ($resolvedOptions === false) {
			return new RrdExecutionResult(
				RrdExecutionStatus::Invalid,
				errorMessage: ' Unsafe path or command framing',
			);
		}

		if ($this->process === null) {
			$initialized = ($this->initPipe)($this->config);

			if ($initialized === false) {
				return new RrdExecutionResult(
					RrdExecutionStatus::PipeUnavailable,
					$resolvedOptions,
					' RRDTOOL_PIPE_UNAVAILABLE',
				);
			}

			$this->process = $initialized[0];
			$this->pipes   = $initialized[1];
		}

		$autoCompression = $this->shouldAutoCompress($command, $resolvedOptions);
		$execStatus      = ($this->executePipe)(
			$command . ' ' . $resolvedOptions . "\r\n",
			$this->pipes,
			$autoCompression,
		);

		if ($execStatus === true) {
			return new RrdExecutionResult(RrdExecutionStatus::Valid, $resolvedOptions);
		}

		if ($execStatus === null) {
			$this->close();

			return new RrdExecutionResult(
				RrdExecutionStatus::PipeBroken,
				$resolvedOptions,
				'RRDTOOL_PIPE_BROKEN',
			);
		}

		return new RrdExecutionResult(RrdExecutionStatus::Invalid, $resolvedOptions);
	}

	public function close(): void {
		if ($this->process !== null) {
			($this->closePipe)($this->process);
			$this->process = null;
			$this->pipes   = [];
		}
	}

	private function shouldAutoCompress(string $command, string $options): bool {
		return in_array($command, self::COMPRESSIBLE_COMMANDS, true)
			&& !str_contains($options, '--imgformat=PNG');
	}
}
