<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Admin;

use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

final class RraAuditor {
	public function __construct(
		private readonly int $defaultStaleDays = 30,
	) {
	}

	/**
	 * @return array{
	 *     rra_path: string,
	 *     total_files: int,
	 *     total_bytes: int,
	 *     stale_days: int|null,
	 *     stale_count: int,
	 *     stale_files: list<array{path: string, size: int, mtime: int, age_days: int}>
	 * }
	 */
	public function audit(string $rraPath, bool $orphansOnly = false, ?int $staleDays = null, ?int $now = null): array {
		$root = realpath($rraPath);
		if ($root === false || !is_dir($root)) {
			throw new RuntimeException('RRA directory is unavailable: ' . $rraPath);
		}

		$effectiveStaleDays = $staleDays ?? ($orphansOnly ? $this->defaultStaleDays : null);
		$referenceTime      = $now ?? time();
		$cutoff             = $effectiveStaleDays !== null ? $referenceTime - ($effectiveStaleDays * 86400) : null;

		$totalFiles = 0;
		$totalBytes = 0;
		$staleFiles = [];

		$directoryIterator = new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS);
		$iterator          = new RecursiveIteratorIterator($directoryIterator, RecursiveIteratorIterator::LEAVES_ONLY);

		foreach ($iterator as $file) {
			if (!$file instanceof SplFileInfo || !$file->isFile()) {
				continue;
			}

			$resolved = realpath($file->getPathname());
			if ($resolved === false || !str_starts_with($resolved, $root . DIRECTORY_SEPARATOR)) {
				continue;
			}

			if (!str_ends_with(strtolower($resolved), '.rrd')) {
				continue;
			}

			$size  = $file->getSize();
			$mtime = $file->getMTime();

			$totalFiles++;
			$totalBytes += $size;

			if ($cutoff !== null && $mtime < $cutoff) {
				$relative = ltrim(substr($resolved, strlen($root)), DIRECTORY_SEPARATOR);
				$ageDays  = (int) floor(($referenceTime - $mtime) / 86400);

				$staleFiles[] = [
					'path'     => str_replace(DIRECTORY_SEPARATOR, '/', $relative),
					'size'     => $size,
					'mtime'    => $mtime,
					'age_days' => max(0, $ageDays),
				];
			}
		}

		return [
			'rra_path'    => $root,
			'total_files' => $totalFiles,
			'total_bytes' => $totalBytes,
			'stale_days'  => $effectiveStaleDays,
			'stale_count' => count($staleFiles),
			'stale_files' => $staleFiles,
		];
	}
}