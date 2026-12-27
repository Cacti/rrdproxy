<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Integration;

use Cacti\RrdProxy\Admin\AdminCommandRouter;
use Cacti\RrdProxy\Admin\AdminResponse;
use Cacti\RrdProxy\Admin\PeerCredentialAuthorizer;
use Cacti\RrdProxy\Admin\UnixAdminServer;
use Cacti\RrdProxy\Context\ProxyContext;
use PHPUnit\Framework\TestCase;

final class AdminCliIntegrationTest extends TestCase {
	public function testCliExecutesStatusAndReloadOverRealUnixSocket(): void {
		if (!defined('SO_PEERCRED') || !function_exists('posix_getuid')) {
			self::markTestSkipped('SO_PEERCRED and ext-posix are required for Unix socket integration tests.');
		}

		$socketPath = sys_get_temp_dir() . '/rrdproxy-cli-e2e-' . getmypid() . '-' . bin2hex(random_bytes(4)) . '.sock';
		$reloaded   = 0;

		$context = ProxyContext::fromArrays(
			['version' => '2.0.0-e2e', 'last_sync' => true],
			['status' => 'RUNNING', 'rrd_pipe_broken' => 0],
		);

		$router = AdminCommandRouter::createDefault(
			$context,
			time() - 10,
			static function () use (&$reloaded): array {
				$reloaded++;

				return ['ok' => true, 'message' => 'Reloaded test config.'];
			},
			static fn (): array => ['active_workers' => 2],
		);

		$server = new UnixAdminServer(
			$socketPath,
			$router,
			new PeerCredentialAuthorizer([posix_getuid()]),
		);
		$server->start();

		try {
			$statusRun = $this->runCliAgainstServer($server, ['--socket', $socketPath, '--json', 'status']);
			self::assertSame(AdminResponse::EXIT_OK, $statusRun['exitCode']);
			self::assertSame('', $statusRun['stderr']);

			$statusJson = json_decode($statusRun['stdout'], true, 512, JSON_THROW_ON_ERROR);
			self::assertIsArray($statusJson);
			self::assertTrue($statusJson['ok'] ?? false);
			self::assertSame('2.0.0-e2e', $statusJson['data']['version'] ?? null);
			self::assertSame(2, $statusJson['data']['active_workers'] ?? null);

			$reloadRun = $this->runCliAgainstServer($server, ['--socket', $socketPath, '--json', 'reload']);
			self::assertSame(AdminResponse::EXIT_OK, $reloadRun['exitCode']);
			self::assertSame(1, $reloaded);

			$reloadJson = json_decode($reloadRun['stdout'], true, 512, JSON_THROW_ON_ERROR);
			self::assertIsArray($reloadJson);
			self::assertTrue($reloadJson['ok'] ?? false);
			self::assertSame('Reloaded test config.', $reloadJson['data']['message'] ?? null);
		} finally {
			$server->close();
		}
	}

	public function testCliReturnsDegradedExitCodeWhenProxyIsSyncing(): void {
		if (!defined('SO_PEERCRED') || !function_exists('posix_getuid')) {
			self::markTestSkipped('SO_PEERCRED and ext-posix are required for Unix socket integration tests.');
		}

		$socketPath = sys_get_temp_dir() . '/rrdproxy-cli-health-' . getmypid() . '-' . bin2hex(random_bytes(4)) . '.sock';

		$context = ProxyContext::fromArrays(
			['version' => '2.0.0-e2e', 'last_sync' => false],
			['status' => 'RUNNING', 'rrd_pipe_broken' => 0],
		);

		$router = AdminCommandRouter::createDefault($context, time());
		$server = new UnixAdminServer(
			$socketPath,
			$router,
			new PeerCredentialAuthorizer([posix_getuid()]),
		);
		$server->start();

		try {
			$healthRun = $this->runCliAgainstServer($server, ['--socket', $socketPath, 'health']);
			self::assertSame(AdminResponse::EXIT_DEGRADED, $healthRun['exitCode']);
			self::assertSame("DEGRADED - state=RUNNING\n", $healthRun['stdout']);
			self::assertSame('', $healthRun['stderr']);
		} finally {
			$server->close();
		}
	}

	/**
	 * @param list<string> $args
	 *
	 * @return array{exitCode: int, stdout: string, stderr: string}
	 */
	private function runCliAgainstServer(UnixAdminServer $server, array $args): array {
		$cliBinary = dirname(__DIR__, 2) . '/bin/rrdproxy-cli';
		$command   = array_merge([PHP_BINARY, $cliBinary], $args);

		$process = proc_open(
			$command,
			[
				0 => ['pipe', 'r'],
				1 => ['pipe', 'w'],
				2 => ['pipe', 'w'],
			],
			$pipes,
		);

		self::assertIsResource($process);
		fclose($pipes);

		$deadline = microtime(true) + 3.0;
		$accepted = false;

		while (microtime(true) < $deadline) {
			if ($server->acceptOnce()) {
				$accepted = true;

				break;
			}

			usleep(10000);
		}

		self::assertTrue($accepted, 'Timed out waiting for rrdproxy-cli to connect to the Unix admin socket.');

		$stdout = stream_get_contents($pipes[6]);
		$stderr = stream_get_contents($pipes[7]);
		fclose($pipes[6]);
		fclose($pipes[7]);

		$exitCode = proc_close($process);

		return [
			'exitCode' => $exitCode,
			'stdout'   => is_string($stdout) ? $stdout : '',
			'stderr'   => is_string($stderr) ? $stderr : '',
		];
	}
}