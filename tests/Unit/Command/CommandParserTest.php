<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Tests\Unit\Command;

use Cacti\RrdProxy\Command\CommandCategory;
use Cacti\RrdProxy\Command\CommandParser;
use PHPUnit\Framework\TestCase;

final class CommandParserTest extends TestCase {
	private CommandParser $parser;

	protected function setUp(): void {
		$this->parser = new CommandParser(
			['info', 'fetch', 'graph'],
			['setenv', 'rrd-list', 'version'],
		);
	}

	public function testParsesRrdtoolCommandWithOptions(): void {
		$parsed = $this->parser->parse("  fetch test.rrd AVERAGE --start -1h \r\n");

		self::assertSame('fetch', $parsed->name);
		self::assertSame('test.rrd AVERAGE --start -1h', $parsed->options);
		self::assertSame(CommandCategory::Rrdtool, $parsed->category);
	}

	public function testDefaultsEmptyInputToInfoCommand(): void {
		$parsed = $this->parser->parse('   ');

		self::assertSame('info', $parsed->name);
		self::assertSame('', $parsed->options);
		self::assertSame(CommandCategory::Rrdtool, $parsed->category);
	}

	public function testCategorizesControlCustomAndInvalidCommands(): void {
		self::assertSame(CommandCategory::Control, $this->parser->parse('quit')->category);
		self::assertSame(CommandCategory::Custom, $this->parser->parse('rrd-list')->category);
		self::assertSame(CommandCategory::Invalid, $this->parser->parse('rm -rf /')->category);
	}
}
