<?php


declare(strict_types=1);

namespace Cacti\RrdProxy\Tests\Unit\Context;

use Cacti\RrdProxy\Context\ProxyContext;
use PHPUnit\Framework\TestCase;

final class ProxyContextTest extends TestCase
{
	public function testDefaultsProvideWizardBaselineWithoutConfigFile(): void
	{
		$context = new ProxyContext();

		self::assertSame('rrdp', $context->getConfig('name'));
		self::assertSame(40301, $context->getConfig('port_client'));
		self::assertSame(40303, $context->getConfig('port_admin'));
		self::assertSame('RUNNING', $context->status()['status']);
		self::assertSame([], $context->msrBuffer());
	}

	public function testFromArraysMergesOverridesAndTracksCounters(): void
	{
		$context = ProxyContext::fromArrays(
			['port_client' => 41301, 'path_rra' => '/var/lib/cacti/rra'],
			['bytes_received' => 128],
			['cmd-1'],
		);

		self::assertSame(41301, $context->getConfig('port_client'));
		self::assertSame('/var/lib/cacti/rra', $context->getConfig('path_rra'));
		self::assertSame(40303, $context->getConfig('port_admin'));

		$context->incrementStatus('bytes_received', 64);
		$context->incrementStatus('queries_rrdtool_total');

		self::assertSame(192, $context->status()['bytes_received']);
		self::assertSame(1, $context->status()['queries_rrdtool_total']);

		$context->appendMsrEntry('cmd-2');
		self::assertSame(['cmd-1', 'cmd-2'], $context->msrBuffer());

		$context->clearMsrBuffer();
		self::assertSame([], $context->msrBuffer());
	}
}