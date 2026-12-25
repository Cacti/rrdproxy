<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Transport;

use Cacti\RrdProxy\Transport\ClientFrameBuffer;
use Cacti\RrdProxy\Transport\FrameLimitExceededException;
use PHPUnit\Framework\TestCase;

final class ClientFrameBufferTest extends TestCase {
	public function testBuffersPartialChunksUntilDelimiterArrives(): void {
		$buffer = new ClientFrameBuffer();

		self::assertSame([], $buffer->append('info test.rrd', 1024));
		self::assertSame(13, $buffer->pendingLength());

		$frames = $buffer->append("_EOT_\r\n", 1024);

		self::assertSame(['info test.rrd'], $frames);
		self::assertSame(0, $buffer->pendingLength());
	}

	public function testSplitsMultipleFramesInSingleChunkAndKeepsRemainder(): void {
		$buffer = new ClientFrameBuffer();

		$frames = $buffer->append("cmd1_EOT_\r\ncmd2_EOT_\r\npart", 1024);

		self::assertSame(['cmd1', 'cmd2'], $frames);
		self::assertSame(4, $buffer->pendingLength());
		self::assertFalse($buffer->hasOversizedPendingFrame(10));
		self::assertTrue($buffer->hasOversizedPendingFrame(3));
	}

	public function testThrowsBeforeDelimiterWhenBufferExceedsLimit(): void {
		$buffer = new ClientFrameBuffer();

		$this->expectException(FrameLimitExceededException::class);
		$buffer->append(str_repeat('A', 20), 10);
	}

	public function testThrowsWhenCompletedFrameExceedsLimit(): void {
		$buffer = new ClientFrameBuffer();

		$this->expectException(FrameLimitExceededException::class);
		$buffer->append("12345678901_EOT_\r\n", 10);
	}
}
