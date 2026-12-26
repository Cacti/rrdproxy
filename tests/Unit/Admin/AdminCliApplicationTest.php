<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Admin;

use Cacti\RrdProxy\Admin\AdminCliApplication;
use Cacti\RrdProxy\Admin\AdminRequest;
use Cacti\RrdProxy\Admin\AdminResponse;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class AdminCliApplicationTest extends TestCase {
	public function testParsesSocketFlagJsonOutputAndMultiWordCommand(): void {
		$capturedSocket  = '';
		$capturedCommand = '';

		$app = new AdminCliApplication(static function (string $socketPath, AdminRequest $request) use (&$capturedSocket, &$capturedCommand): AdminResponse {
			$capturedSocket  = $socketPath;
			$capturedCommand = $request->command;

			return AdminResponse::ok(['buffer_entries' => 3]);
		});

		$result = $app->run(['rrdproxy-cli', '--socket', '/tmp/custom.sock', '--json', 'msr', 'status']);

		self::assertSame(AdminResponse::EXIT_OK, $result['exitCode']);
		self::assertSame('/tmp/custom.sock', $capturedSocket);
		self::assertSame('msr status', $capturedCommand);
		self::assertSame('', $result['stderr']);
		self::assertStringContainsString('"buffer_entries": 3', $result['stdout']);
	}

	public function testHealthPropagatesDegradedExitCode(): void {
		$app = new AdminCliApplication(static fn (): AdminResponse => AdminResponse::ok(['state' => 'SYNCING'], AdminResponse::EXIT_DEGRADED));

		$result = $app->run(['rrdproxy-cli', 'health']);

		self::assertSame(AdminResponse::EXIT_DEGRADED, $result['exitCode']);
		self::assertSame("DEGRADED - state=SYNCING\n", $result['stdout']);
	}

	public function testTransportErrorReturnsCriticalExitCode(): void {
		$app = new AdminCliApplication(static function (): AdminResponse {
			throw new RuntimeException('Socket not found');
		});

		$result = $app->run(['rrdproxy-cli', '--json', 'status']);

		self::assertSame(AdminResponse::EXIT_CRITICAL, $result['exitCode']);
		self::assertStringContainsString('"ok": false', $result['stdout']);
		self::assertStringContainsString('Socket not found', $result['stdout']);
	}
}
