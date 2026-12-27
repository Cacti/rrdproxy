<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Admin;

use Cacti\RrdProxy\Admin\RraAuditor;
use PHPUnit\Framework\TestCase;

final class RraAuditorTest extends TestCase {
	public function testAuditCountsRrdFilesAndDetectsStaleOnes(): void {
		$baseDir = sys_get_temp_dir() . '/rrdproxy-audit-' . getmypid() . '-' . bin2hex(random_bytes(4));
		$subDir  = $baseDir . '/host_1';
		mkdir($subDir, 0700, true);

		$freshFile = $subDir . '/fresh.rrd';
		$staleFile = $subDir . '/stale.rrd';
		$otherFile = $subDir . '/ignore.txt';

		file_put_contents($freshFile, '1234');
		file_put_contents($staleFile, '123456');
		file_put_contents($otherFile, 'ignored');

		$now = 1_700_000_000;
		touch($freshFile, $now - 86400);
		touch($staleFile, $now - (45 * 86400));

		try {
			$result = (new RraAuditor())->audit($baseDir, true, null, $now);

			self::assertSame(2, $result['total_files']);
			self::assertSame(10, $result['total_bytes']);
			self::assertSame(30, $result['stale_days']);
			self::assertSame(1, $result['stale_count']);
			self::assertSame('host_1/stale.rrd', $result['stale_files'][0]['path']);
			self::assertSame(45, $result['stale_files'][0]['age_days']);
		} finally {
			@unlink($freshFile);
			@unlink($staleFile);
			@unlink($otherFile);
			@rmdir($subDir);
			@rmdir($baseDir);
		}
	}
}