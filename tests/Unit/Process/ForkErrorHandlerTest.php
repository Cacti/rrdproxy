<?php

declare(strict_types=1);

namespace Cacti\RrdProxy\Tests\Unit\Process;

use Cacti\RrdProxy\Process\ForkErrorHandler;
use PHPUnit\Framework\TestCase;
use Socket;
use Error;

final class ForkErrorHandlerTest extends TestCase
{
	public function testHandleClosesSocketsLogsFailureAndReturnsMinusOne(): void
	{
		$ipcPair = [];
		self::assertTrue(socket_create_pair(AF_UNIX, SOCK_STREAM, 0, $ipcPair));

		$clientPair = [];
		self::assertTrue(socket_create_pair(AF_UNIX, SOCK_STREAM, 0, $clientPair));

		[$ipcParent, $ipcChild] = $ipcPair;
		[$clientSocket, $remotePeer] = $clientPair;

		$loggedMessages = [];
		$result = ForkErrorHandler::handle(
			$ipcParent,
			$ipcChild,
			$clientSocket,
			static function (string $message) use (&$loggedMessages): void {
				$loggedMessages[] = $message;
			},
			3,
		);

		self::assertSame(-1, $result);
		self::assertCount(1, $loggedMessages);
		self::assertStringContainsString('type 3', $loggedMessages[0]);

		self::assertSocketClosed($ipcParent);
		self::assertSocketClosed($ipcChild);
		self::assertSocketClosed($clientSocket);

		@socket_close($remotePeer);
	}

	private static function assertSocketClosed(Socket $socket): void
	{
		try {
			$option = socket_get_option($socket, SOL_SOCKET, SO_TYPE);
			self::fail('Expected socket to be closed, got option: ' . var_export($option, true));
		} catch (Error $e) {
			self::assertStringContainsString('already been closed', $e->getMessage());
		}
	}
}