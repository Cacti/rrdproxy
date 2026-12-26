<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Admin;

use Cacti\RrdProxy\Admin\PeerCredentialAuthorizer;
use PHPUnit\Framework\TestCase;

final class PeerCredentialAuthorizerTest extends TestCase {
	public function testAllowsRootAndConfiguredServiceUser(): void {
		$auth = PeerCredentialAuthorizer::forServiceUser(
			'cacti',
			static fn (string $name): array|false => $name === 'cacti' ? ['uid' => 1001, 'gid' => 1001] : false,
		);

		self::assertTrue($auth->isAuthorized(0, 0));
		self::assertTrue($auth->isAuthorized(1001, 1001));
		self::assertTrue($auth->isAuthorized(1002, 1001));
		self::assertFalse($auth->isAuthorized(1002, 1002));
		self::assertFalse($auth->isAuthorized(-1, 0));
	}

	public function testFallsBackToRootOnlyWhenServiceUserMissing(): void {
		$auth = PeerCredentialAuthorizer::forServiceUser(
			'missing',
			static fn (string $name): false => false,
		);

		self::assertTrue($auth->isAuthorized(0));
		self::assertFalse($auth->isAuthorized(1000));
	}
}