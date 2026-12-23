<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Command;

use Cacti\RrdProxy\Command\RraCommandHandler;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class RraCommandHandlerTest extends TestCase {
	private string $tempDir;
	private string $rraDir;
	private string $archiveDir;

	protected function setUp(): void {
		$this->tempDir    = sys_get_temp_dir() . '/rrdproxy_rra_test_' . uniqid('', true);
		$this->rraDir     = $this->tempDir . '/rra';
		$this->archiveDir = $this->tempDir . '/archive';

		mkdir($this->rraDir, 0700, true);
		mkdir($this->archiveDir, 0700, true);
	}

	protected function tearDown(): void {
		if (!is_dir($this->tempDir)) {
			return;
		}

		$iterator = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($this->tempDir, RecursiveDirectoryIterator::SKIP_DOTS),
			RecursiveIteratorIterator::CHILD_FIRST,
		);

		/** @var SplFileInfo $item */
		foreach ($iterator as $item) {
			if ($item->isDir()) {
				rmdir($item->getPathname());
			} else {
				unlink($item->getPathname());
			}
		}

		rmdir($this->tempDir);
	}

	public function testRrdListCompressesOnlyRrdFiles(): void {
		mkdir($this->rraDir . '/host1', 0700, true);
		file_put_contents($this->rraDir . '/host1/cpu.rrd', 'rrd-bytes');
		file_put_contents($this->rraDir . '/host1/notes.txt', 'ignore');

		$handler = $this->createHandler();
		$result  = $handler->handle('rrd-list', []);

		self::assertTrue($result->handled);
		$decoded = gzdecode($result->response);
		self::assertIsString($decoded);
		self::assertStringContainsString('host1/cpu.rrd,9,', $decoded);
		self::assertStringNotContainsString('notes.txt', $decoded);
		self::assertStringEndsWith('OK u:0.00', $decoded);
	}

	public function testMkdirArchiveUnlinkAndRmdirLifecycle(): void {
		$handler = $this->createHandler();

		$mkdir = $handler->handle('mkdir', ['device1']);
		self::assertTrue($mkdir->succeeded);
		self::assertDirectoryExists($this->rraDir . '/device1');

		file_put_contents($this->rraDir . '/device1/traffic.rrd', 'data');
		file_put_contents($this->rraDir . '/device1/keep.txt', 'data');

		$archive = $handler->handle('archive', ['device1/traffic.rrd']);
		self::assertTrue($archive->succeeded);
		self::assertFileDoesNotExist($this->rraDir . '/device1/traffic.rrd');
		self::assertFileExists($this->archiveDir . '/device1/traffic.rrd');

		$unlinkNonRrd = $handler->handle('unlink', ['device1/keep.txt']);
		self::assertFalse($unlinkNonRrd->succeeded);
		self::assertSame('ERROR:', $unlinkNonRrd->response);

		unlink($this->rraDir . '/device1/keep.txt');
		$rmdir = $handler->handle('rmdir', ['device1']);
		self::assertTrue($rmdir->succeeded);
		self::assertDirectoryDoesNotExist($this->rraDir . '/device1');
	}

	public function testRemovespikesPassesEnvironmentAndParsesResult(): void {
		$capturedCommand = [];
		$capturedEnv     = [];

		$handler = $this->createHandler(
			parseRemovespikesOptions: static fn (string $raw): array => ['-R=' . trim($raw)],
			runProcess: static function (array $command, array $env) use (&$capturedCommand, &$capturedEnv): array {
				$capturedCommand = $command;
				$capturedEnv     = $env;

				return ['status' => 0, 'stdout' => 'Spikes removed', 'stderr' => ''];
			},
		);

		$result = $handler->handle('removespikes', ['cpu.rrd'], 'cpu.rrd');

		self::assertTrue($result->handled);
		self::assertTrue($result->succeeded);
		self::assertSame("Spikes removed\r\nOK u:0.00", $result->response);
		self::assertSame(['/usr/bin/php', '-q', '/opt/cli/removespikes.php', '-R=cpu.rrd'], $capturedCommand);
		self::assertSame('/usr/bin/rrdtool', $capturedEnv['RRDP_RRDTOOL_PATH']);
	}

	/**
	 * @param null|callable(string): (list<string>|false)                                                                    $parseRemovespikesOptions
	 * @param null|callable(list<string>, array<string, string>): (array{status: int, stdout: string, stderr: string}|false) $runProcess
	 */
	private function createHandler(
		?callable $parseRemovespikesOptions = null,
		?callable $runProcess = null,
	): RraCommandHandler {
		$resolveWithin = static function (string $base, string $relative, bool $mustExist): string|false {
			$baseReal = realpath($base);

			if ($baseReal === false) {
				return false;
			}

			$candidate = $baseReal . '/' . ltrim(str_replace('\\', '/', $relative), '/');

			if ($mustExist) {
				$real = realpath($candidate);

				return $real !== false && str_starts_with($real, $baseReal . '/') ? $real : false;
			}

			return str_contains($relative, '..') ? false : $candidate;
		};

		return new RraCommandHandler(
			$this->rraDir,
			$this->archiveDir,
			'/usr/bin/rrdtool',
			'/opt/cli',
			'/usr/bin/php',
			fn (string $path, bool $mustExist): string|false => $resolveWithin($this->rraDir, $path, $mustExist),
			$resolveWithin,
			static fn (string $path, string $base): bool => str_starts_with($path, $base . '/'),
			static fn (): string => '',
			$parseRemovespikesOptions ?? static fn (): false => false,
			$runProcess ?? static fn (): false => false,
			static fn (): array => ['PATH' => '/usr/bin'],
		);
	}
}
