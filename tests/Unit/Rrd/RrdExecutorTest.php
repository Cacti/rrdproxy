<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Rrd;

use Cacti\RrdProxy\Rrd\RrdExecutionStatus;
use Cacti\RrdProxy\Rrd\RrdExecutor;
use PHPUnit\Framework\TestCase;

final class RrdExecutorTest extends TestCase {
	public function testRejectsUnsafeFramingWithoutOpeningPipe(): void {
		$pipeInitialized = false;
		$executor        = new RrdExecutor(
			[],
			static fn (string $options): bool => str_contains($options, ';'),
			static fn (string $cmd, string $options): string => $options,
			static function () use (&$pipeInitialized): array {
				$pipeInitialized = true;

				return ['proc', []];
			},
			static fn (): bool => true,
			static function (): void {
			},
		);

		$result = $executor->execute('info', 'test.rrd; rm -rf /');

		self::assertSame(RrdExecutionStatus::Invalid, $result->status);
		self::assertSame(' Unsafe path or command framing', $result->errorMessage);
		self::assertFalse($pipeInitialized);
	}

	public function testReusesPipeAndDisablesCompressionForPngGraphs(): void {
		$initCount = 0;
		$captured  = [];

		$executor = new RrdExecutor(
			['path_rrdtool' => '/usr/bin/rrdtool'],
			static fn (): bool => false,
			static fn (string $cmd, string $options): string => '/rra/' . $options,
			static function () use (&$initCount): array {
				$initCount++;

				return ['proc-1', ['pipe-in']];
			},
			static function (string $cmdLine, array $pipes, bool $compress) use (&$captured): bool {
				$captured[] = [$cmdLine, $compress];

				return true;
			},
			static function (): void {
			},
		);

		$first  = $executor->execute('fetch', 'cpu.rrd AVERAGE');
		$second = $executor->execute('graph', 'out.png --imgformat=PNG');

		self::assertSame(RrdExecutionStatus::Valid, $first->status);
		self::assertSame('/rra/cpu.rrd AVERAGE', $first->resolvedOptions);
		self::assertSame(RrdExecutionStatus::Valid, $second->status);
		self::assertSame(1, $initCount);
		self::assertSame([
			["fetch /rra/cpu.rrd AVERAGE\r\n", true],
			["graph /rra/out.png --imgformat=PNG\r\n", false],
		], $captured);
	}

	public function testClosesAndResetsPipeWhenExecutionBreaks(): void {
		$closedProcesses = [];
		$initCount       = 0;
		$responses       = [null, true];

		$executor = new RrdExecutor(
			[],
			static fn (): bool => false,
			static fn (string $cmd, string $options): string => $options,
			static function () use (&$initCount): array {
				$initCount++;

				return ['proc-' . $initCount, []];
			},
			static function () use (&$responses): ?bool {
				return array_shift($responses);
			},
			static function (mixed $process) use (&$closedProcesses): void {
				$closedProcesses[] = $process;
			},
		);

		$broken    = $executor->execute('info', 'a.rrd');
		$recovered = $executor->execute('info', 'a.rrd');

		self::assertSame(RrdExecutionStatus::PipeBroken, $broken->status);
		self::assertSame('RRDTOOL_PIPE_BROKEN', $broken->errorMessage);
		self::assertSame(['proc-1'], $closedProcesses);
		self::assertSame(RrdExecutionStatus::Valid, $recovered->status);
		self::assertSame(2, $initCount);
	}
}
