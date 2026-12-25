<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit;

use PHPUnit\Framework\TestCase;

final class SmokeTest extends TestCase {
	public function testRuntimeMeetsBaseline(): void {
		self::assertGreaterThanOrEqual(80400, PHP_VERSION_ID);
		self::assertTrue(extension_loaded('sockets'));
		self::assertTrue(extension_loaded('zlib'));
	}
}
