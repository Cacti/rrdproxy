<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Command;

use Cacti\RrdProxy\Command\CustomCommandHandler;
use PHPUnit\Framework\TestCase;

final class CustomCommandHandlerTest extends TestCase {
	public function testSetEnvStripsControlCharactersForAllowedVariable(): void {
		$written = [];
		$handler = $this->createHandler(putEnv: static function (string $assignment) use (&$written): bool {
			$written[] = $assignment;

			return true;
		});

		$result = $handler->handle('setenv', ['RRD_DEFAULT_FONT', "DejaVu\r\nSans\0"]);

		self::assertTrue($result->handled);
		self::assertSame('OK u:0.00', $result->response);
		self::assertSame(['RRD_DEFAULT_FONT=DejaVuSans'], $written);
	}

	public function testSetEnvRejectsDisallowedVariable(): void {
		$called  = false;
		$handler = $this->createHandler(putEnv: static function () use (&$called): bool {
			$called = true;

			return true;
		});

		$result = $handler->handle('setenv', ['PATH', '/tmp']);

		self::assertTrue($result->handled);
		self::assertSame('ERROR: % setenv <name> <value>', $result->response);
		self::assertFalse($called);
	}

	public function testGetEnvReturnsValueForAllowedVariable(): void {
		$handler = $this->createHandler(getEnv: static fn (string $name): string|false => $name === 'RRD_DEFAULT_FONT' ? 'Arial' : false);

		$result = $handler->handle('getenv', ['RRD_DEFAULT_FONT']);

		self::assertTrue($result->handled);
		self::assertSame("Arial\nOK u:0.00", $result->response);
	}

	public function testSetCnnTimeoutHandlesDisableNumericAndInvalidValues(): void {
		$handler = $this->createHandler();

		$disabled = $handler->handle('setcnn', ['timeout', 'off']);
		$clamped  = $handler->handle('setcnn', ['timeout', '9999']);
		$negative = $handler->handle('setcnn', ['timeout', '-120']);
		$invalid  = $handler->handle('setcnn', ['timeout', 'abc']);

		self::assertSame(3600, $disabled->newTimeout);
		self::assertSame("% Timeout 3600s.\nOK u:0.00", $disabled->response);
		self::assertSame(3600, $clamped->newTimeout);
		self::assertSame(120, $negative->newTimeout);
		self::assertNull($invalid->newTimeout);
		self::assertSame('ERROR: % Out of range.', $invalid->response);
	}

	public function testVersionAndUnhandledCommands(): void {
		$handler = $this->createHandler();

		$version   = $handler->handle('version', []);
		$unhandled = $handler->handle('rrd-list', []);

		self::assertTrue($version->handled);
		self::assertSame("RRDtool Proxy Server v1.2.32\r\nOK u:0.00", $version->response);
		self::assertFalse($unhandled->handled);
	}

	private function createHandler(
		?callable $getEnv = null,
		?callable $putEnv = null,
	): CustomCommandHandler {
		return new CustomCommandHandler(
			['RRD_DEFAULT_FONT', 'RRDCACHED_STRIPPATH'],
			['timeout'],
			3600,
			'RRDtool Proxy Server v1.2.32',
			$getEnv ?? static fn (): false => false,
			$putEnv ?? static fn (): bool => true,
		);
	}
}
