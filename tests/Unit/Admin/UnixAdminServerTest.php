<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Admin;

use Cacti\RrdProxy\Admin\AdminCommandRouter;
use Cacti\RrdProxy\Admin\AdminRequest;
use Cacti\RrdProxy\Admin\AdminResponse;
use Cacti\RrdProxy\Admin\PeerCredentialAuthorizer;
use Cacti\RrdProxy\Admin\UnixAdminServer;
use Cacti\RrdProxy\Context\ProxyContext;
use PHPUnit\Framework\TestCase;

final class UnixAdminServerTest extends TestCase {
	public function testServesJsonCommandsOverUnixSocket(): void {
		if (!defined('SO_PEERCRED') || !function_exists('posix_getuid')) {
			self::markTestSkipped('SO_PEERCRED and ext-posix are required for Unix socket peer credential tests.');
		}

		$socketPath = sys_get_temp_dir() . '/rrdproxy-admin-test-' . getmypid() . '.sock';
		$uid        = posix_getuid();
		$router     = AdminCommandRouter::createDefault(ProxyContext::fromArrays(['version' => '2.0.0-test']), time());
		$authorizer = new PeerCredentialAuthorizer([$uid]);
		$server     = new UnixAdminServer($socketPath, $router, $authorizer);

		$server->start();

		try {
			$client = socket_create(AF_UNIX, SOCK_STREAM, 0);
			self::assertNotFalse($client);
			self::assertTrue(socket_connect($client, $socketPath));

			$payload = new AdminRequest('status')->toJson() . "\n";
			socket_write($client, $payload, strlen($payload));

			self::assertTrue($server->acceptOnce());

			$rawResponse = socket_read($client, 8192);
			socket_close($client);

			self::assertIsString($rawResponse);
			$response = AdminResponse::fromJson($rawResponse);

			self::assertTrue($response->ok);
			self::assertSame('2.0.0-test', $response->data['version']);
		} finally {
			$server->close();
		}

		self::assertFileDoesNotExist($socketPath);
	}

	public function testRejectsUnauthorizedPeerCredentials(): void {
		if (!defined('SO_PEERCRED')) {
			self::markTestSkipped('SO_PEERCRED is required for Unix socket peer credential tests.');
		}

		$socketPath = sys_get_temp_dir() . '/rrdproxy-admin-deny-' . getmypid() . '.sock';
		$router     = AdminCommandRouter::createDefault(new ProxyContext(), time());
		$authorizer = new PeerCredentialAuthorizer();
		$server     = new UnixAdminServer($socketPath, $router, $authorizer);

		$server->start();

		try {
			$client = socket_create(AF_UNIX, SOCK_STREAM, 0);
			self::assertNotFalse($client);
			self::assertTrue(socket_connect($client, $socketPath));

			$payload = new AdminRequest('status')->toJson() . "\n";
			socket_write($client, $payload, strlen($payload));

			self::assertTrue($server->acceptOnce());

			$rawResponse = socket_read($client, 8192);
			socket_close($client);

			self::assertIsString($rawResponse);
			$response = AdminResponse::fromJson($rawResponse);

			self::assertFalse($response->ok);
			self::assertSame('Unauthorized peer credentials.', $response->error);
		} finally {
			$server->close();
		}
	}
}
