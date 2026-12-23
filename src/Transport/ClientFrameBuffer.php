<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Transport;

final class ClientFrameBuffer {
	public const DEFAULT_DELIMITER = "_EOT_\r\n";

	private string $buffer = '';

	/**
	 * @param non-empty-string $delimiter
	 */
	public function __construct(
		private readonly string $delimiter = self::DEFAULT_DELIMITER,
	) {
	}

	/**
	 * Appends a socket chunk and returns all complete frames.
	 *
	 * @return list<string>
	 *
	 * @throws FrameLimitExceededException
	 */
	public function append(string $chunk, int $maxFrameSize): array {
		$this->buffer .= $chunk;

		if (!str_contains($this->buffer, $this->delimiter)) {
			if (strlen($this->buffer) > $maxFrameSize + strlen($this->delimiter)) {
				throw new FrameLimitExceededException('Client request exceeded the maximum frame size.');
			}

			return [];
		}

		$frames       = explode($this->delimiter, $this->buffer);
		$this->buffer = array_pop($frames);

		foreach ($frames as $frame) {
			if (strlen($frame) > $maxFrameSize) {
				throw new FrameLimitExceededException('Client request exceeded the maximum frame size.');
			}
		}

		return $frames;
	}

	public function pendingLength(): int {
		return strlen($this->buffer);
	}

	public function hasOversizedPendingFrame(int $maxFrameSize): bool {
		return strlen($this->buffer) > $maxFrameSize;
	}
}
