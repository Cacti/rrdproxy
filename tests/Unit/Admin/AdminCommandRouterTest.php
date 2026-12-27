<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Admin;

use Cacti\RrdProxy\Admin\AdminCommandRouter;
use Cacti\RrdProxy\Admin\AdminRequest;
use Cacti\RrdProxy\Admin\AdminResponse;
use Cacti\RrdProxy\Context\ProxyContext;
use PHPUnit\Framework\TestCase;

final class AdminCommandRouterTest extends TestCase {
	public function testStatusAndClassicAliasReturnContextSnapshot(): void {
		$context = ProxyContext::fromArrays(['version' => '2.0.0-dev', 'last_sync' => true]);
		$router  = AdminCommandRouter::createDefault(
			$context,
			time() - 120,
			null,
			static fn (): array => ['active_workers' => 4],
		);

		$response = $router->dispatch(new AdminRequest('status'));
		self::assertTrue($response->ok);
		self::assertSame(AdminResponse::EXIT_OK, $response->exitCode);
		self::assertSame('2.0.0-dev', $response->data['version']);
		self::assertSame(['active_workers' => 4], $response->data['runtime']);
		self::assertGreaterThanOrEqual(120, $response->data['uptime']);

		$aliasResponse = $router->dispatch(new AdminRequest('SHOW   VERSION'));
		self::assertTrue($aliasResponse->ok);
		self::assertSame('2.0.0-dev', $aliasResponse->data['version']);
	}

	public function testHealthReflectsSyncingAndBrokenPipeStates(): void {
		$healthy = AdminCommandRouter::createDefault(ProxyContext::fromArrays(['last_sync' => true]), time());
		self::assertSame(AdminResponse::EXIT_OK, $healthy->dispatch(new AdminRequest('health'))->exitCode);

		$syncing = AdminCommandRouter::createDefault(ProxyContext::fromArrays(['last_sync' => false]), time());
		$syncRes = $syncing->dispatch(new AdminRequest('health'));
		self::assertTrue($syncRes->ok);
		self::assertSame(AdminResponse::EXIT_DEGRADED, $syncRes->exitCode);
		self::assertSame('SYNCING', $syncRes->data['state']);

		$brokenCtx = ProxyContext::fromArrays(['last_sync' => true], ['rrd_pipe_broken' => 1]);
		$broken    = AdminCommandRouter::createDefault($brokenCtx, time());
		$brkRes    = $broken->dispatch(new AdminRequest('health'));
		self::assertFalse($brkRes->ok);
		self::assertSame(AdminResponse::EXIT_CRITICAL, $brkRes->exitCode);
	}

	public function testMetricsAndMsrStatusAndReload(): void {
		$context = ProxyContext::fromArrays(['last_sync' => true], ['queries_rrdtool_total' => 99], ['entry-1']);
		$reloads = 0;

		$router = AdminCommandRouter::createDefault(
			$context,
			time(),
			static function () use (&$reloads): array {
				$reloads++;

				return ['ok' => true, 'message' => 'Reloaded 2 peers'];
			},
		);

		$metrics = $router->dispatch(new AdminRequest('show counters'));
		self::assertTrue($metrics->ok);
		self::assertIsArray($metrics->data['counters']);
		self::assertSame(99, $metrics->data['counters']['queries_rrdtool_total']);

		$msr = $router->dispatch(new AdminRequest('msr status'));
		self::assertTrue($msr->ok);
		self::assertSame(1, $msr->data['buffer_entries']);

		$reload = $router->dispatch(new AdminRequest('reload'));
		self::assertTrue($reload->ok);
		self::assertSame(1, $reloads);
		self::assertSame('Reloaded 2 peers', $reload->data['message']);
	}

	public function testUnknownCommandReturnsError(): void {
		$router   = AdminCommandRouter::createDefault(new ProxyContext(), time());
		$response = $router->dispatch(new AdminRequest('does.not.exist'));

		self::assertFalse($response->ok);
		self::assertSame(AdminResponse::EXIT_CRITICAL, $response->exitCode);
		self::assertSame('Unknown admin command: does.not.exist', $response->error);
	}
}
