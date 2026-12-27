<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Admin;

use Cacti\RrdProxy\Admin\AdminRequest;
use Cacti\RrdProxy\Admin\AdminResponse;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class AdminProtocolTest extends TestCase {
	public function testRequestRoundTrip(): void {
		$request = new AdminRequest('msr.sync', ['peer' => '10.0.0.2', 'mode' => 'delta']);
		$decoded = AdminRequest::fromJson($request->toJson() . "\n");

		self::assertSame('msr.sync', $decoded->command);
		self::assertSame(['peer' => '10.0.0.2', 'mode' => 'delta'], $decoded->args);
	}

	public function testRequestRejectsInvalidJsonOrMissingCommand(): void {
		$this->expectException(InvalidArgumentException::class);
		AdminRequest::fromJson('{"args": {}}');
	}

	public function testRequestRejectsEmptyCommand(): void {
		$this->expectException(InvalidArgumentException::class);
		$request = new AdminRequest('   ');
		self::fail('Expected InvalidArgumentException for command: ' . $request->command);
	}

	public function testResponseOkAndErrorRoundTrip(): void {
		$ok      = AdminResponse::ok(['uptime' => 42, 'syncing' => false], AdminResponse::EXIT_DEGRADED);
		$decoded = AdminResponse::fromJson($ok->toJson());

		self::assertTrue($decoded->ok);
		self::assertSame(AdminResponse::EXIT_DEGRADED, $decoded->exitCode);
		self::assertSame(['uptime' => 42, 'syncing' => false], $decoded->data);
		self::assertNull($decoded->error);

		$err        = AdminResponse::error('Permission denied');
		$decodedErr = AdminResponse::fromJson($err->toJson());

		self::assertFalse($decodedErr->ok);
		self::assertSame(AdminResponse::EXIT_CRITICAL, $decodedErr->exitCode);
		self::assertSame('Permission denied', $decodedErr->error);
	}
}
