<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Command;

use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class RraCommandHandler {
	/**
	 * @param callable(string, bool): (string|false)                                                                    $resolveRraPath
	 * @param callable(string, string, bool): (string|false)                                                            $resolvePathWithin
	 * @param callable(string, string): bool                                                                            $pathIsWithin
	 * @param callable(string): (string|false|null)                                                                     $shellExec
	 * @param callable(string): (list<string>|false)                                                                    $parseRemovespikesOptions
	 * @param callable(list<string>, array<string, string>): (array{status: int, stdout: string, stderr: string}|false) $runProcess
	 * @param callable(): array<string, string>                                                                         $getEnvAll
	 */
	public function __construct(
		private readonly string $rraPath,
		private readonly string $archivePath,
		private readonly string $rrdtoolPath,
		private readonly string $cliPath,
		private readonly string $phpBinary,
		private readonly mixed $resolveRraPath,
		private readonly mixed $resolvePathWithin,
		private readonly mixed $pathIsWithin,
		private readonly mixed $shellExec,
		private readonly mixed $parseRemovespikesOptions,
		private readonly mixed $runProcess,
		private readonly mixed $getEnvAll,
		private readonly string $rrdOk = 'OK u:0.00',
		private readonly string $rrdError = 'ERROR:',
	) {
	}

	/**
	 * @param array<int|string, mixed> $options
	 */
	public function handle(string $command, array $options, string $rawOptions = ''): CustomCommandResult {
		$args = array_values(array_map(
			static function (mixed $item): string {
				if (is_string($item)) {
					return $item;
				}

				return is_scalar($item) ? (string) $item : '';
			},
			$options,
		));

		return match ($command) {
			'fc-list'               => $this->handleFcList(),
			'rrd-list'              => $this->handleRrdList(),
			'filemtime'             => $this->handleFileMtime($args),
			'file_exists', 'is_dir' => $this->handlePathPredicate($command, $args),
			'mkdir'                 => $this->handleMkdir($args),
			'rmdir'                 => $this->handleRmdir($args),
			'archive'               => $this->handleArchive($args),
			'unlink'                => $this->handleUnlink($args),
			'removespikes'          => $this->handleRemovespikes($rawOptions),
			default                 => CustomCommandResult::unhandled(),
		};
	}

	private function handleFcList(): CustomCommandResult {
		$output = ($this->shellExec)('fc-list');
		$text   = is_string($output) ? $output : '';

		return new CustomCommandResult(
			handled: true,
			response: $text . "\n" . $this->rrdOk,
			logMessage: $this->rrdOk,
		);
	}

	private function handleRrdList(): CustomCommandResult {
		clearstatcache();
		$rraRoot = realpath($this->rraPath);

		if ($rraRoot === false) {
			return new CustomCommandResult(
				handled: true,
				response: $this->rrdError . ' RRA path is unavailable',
			);
		}

		$buffer      = '';
		$dirIterator = new RecursiveDirectoryIterator($rraRoot);
		$iterator    = new RecursiveIteratorIterator($dirIterator, RecursiveIteratorIterator::SELF_FIRST);

		/** @var SplFileInfo $file */
		foreach ($iterator as $file) {
			$resolvedPath = realpath($file->getPathname());

			if ($resolvedPath !== false
				&& ($this->pathIsWithin)($resolvedPath, $rraRoot)
				&& str_ends_with(strtolower($resolvedPath), '.rrd')) {
				$relative = ltrim(substr($resolvedPath, strlen($rraRoot)), DIRECTORY_SEPARATOR);
				$buffer .= $relative . ',' . $file->getSize() . ',' . $file->getMTime() . "\r\n";
			}
		}

		$buffer .= $this->rrdOk;
		$rawLength  = strlen($buffer);
		$compressed = gzencode($buffer, 1);

		if ($compressed === false) {
			return new CustomCommandResult(
				handled: true,
				response: $this->rrdError . ' Failed to compress RRD list',
			);
		}

		$compressedLength = strlen($compressed);
		$ratio            = $compressedLength > 0 ? round($rawLength / $compressedLength, 2) : 0.0;

		return new CustomCommandResult(
			handled: true,
			response: $compressed,
			logMessage: $this->rrdOk . ', payload: ' . $compressedLength . ' Bytes, compression: on , ratio: ' . $ratio . ' , packets: 1',
		);
	}

	/**
	 * @param list<string> $args
	 */
	private function handleFileMtime(array $args): CustomCommandResult {
		$path     = count($args) === 1 ? ($this->resolveRraPath)($args[0], true) : false;
		$mtime    = $path !== false ? filemtime($path) : false;
		$response = $mtime === false ? $this->rrdError : $mtime . "\r\n" . $this->rrdOk;

		return new CustomCommandResult(
			handled: true,
			response: $response,
			logMessage: $response,
		);
	}

	/**
	 * @param list<string> $args
	 */
	private function handlePathPredicate(string $command, array $args): CustomCommandResult {
		$path      = count($args) === 1 ? ($this->resolveRraPath)($args[0], true) : false;
		$succeeded = false;

		if ($path !== false) {
			$succeeded = $command === 'file_exists' ? file_exists($path) : is_dir($path);
		}

		$response = $succeeded ? $this->rrdOk : $this->rrdError;

		return new CustomCommandResult(
			handled: true,
			response: $response,
			logMessage: $response,
			succeeded: $succeeded,
		);
	}

	/**
	 * @param list<string> $args
	 */
	private function handleMkdir(array $args): CustomCommandResult {
		$path      = count($args) === 1 ? ($this->resolveRraPath)($args[0], false) : false;
		$succeeded = $path !== false && mkdir($path, 0700, true);
		$response  = $succeeded ? $this->rrdOk : $this->rrdError;

		return new CustomCommandResult(
			handled: true,
			response: $response,
			logMessage: $response,
			succeeded: $succeeded,
		);
	}

	/**
	 * @param list<string> $args
	 */
	private function handleRmdir(array $args): CustomCommandResult {
		$path = count($args) === 1 ? ($this->resolveRraPath)($args[0], true) : false;
		$root = realpath($this->rraPath);

		// Remove the named directory, never the target of a final symlink.
		$succeeded = $path !== false
			&& $root !== false
			&& $path !== $root
			&& is_dir($path)
			&& @rmdir($root . '/' . rtrim(str_replace('\\', '/', $args[0]), '/'));

		return new CustomCommandResult(
			handled: true,
			response: $succeeded ? $this->rrdOk : $this->rrdError,
			succeeded: $succeeded,
		);
	}

	/**
	 * @param list<string> $args
	 */
	private function handleArchive(array $args): CustomCommandResult {
		$sourceFile  = count($args) === 1 ? ($this->resolveRraPath)($args[0], true) : false;
		$archiveBase = $this->archivePath !== '' ? realpath($this->archivePath) : false;
		$rraRoot     = realpath($this->rraPath);
		$succeeded   = false;

		if ($sourceFile !== false
			&& str_ends_with(strtolower($sourceFile), '.rrd')
			&& $archiveBase !== false
			&& $rraRoot !== false) {
			$relative   = ltrim(substr($sourceFile, strlen($rraRoot)), DIRECTORY_SEPARATOR);
			$targetFile = ($this->resolvePathWithin)($archiveBase, $relative, false);

			if ($targetFile !== false) {
				$targetDir = dirname($targetFile);

				if (!is_dir($targetDir)) {
					mkdir($targetDir, 0700, true);
				}

				$succeeded = rename($sourceFile, $targetFile);
			}
		}

		$response = $succeeded ? $this->rrdOk : $this->rrdError;

		return new CustomCommandResult(
			handled: true,
			response: $response,
			logMessage: $response,
			succeeded: $succeeded,
		);
	}

	/**
	 * @param list<string> $args
	 */
	private function handleUnlink(array $args): CustomCommandResult {
		$path      = count($args) === 1 ? ($this->resolveRraPath)($args[0], true) : false;
		$succeeded = $path !== false && str_ends_with(strtolower($path), '.rrd') && unlink($path);
		$response  = $succeeded ? $this->rrdOk : $this->rrdError;

		return new CustomCommandResult(
			handled: true,
			response: $response,
			logMessage: $response,
			succeeded: $succeeded,
		);
	}

	private function handleRemovespikes(string $rawOptions): CustomCommandResult {
		$parsedOptions = ($this->parseRemovespikesOptions)($rawOptions);
		$environment   = array_merge(($this->getEnvAll)(), ['RRDP_RRDTOOL_PATH' => $this->rrdtoolPath]);
		$command       = $parsedOptions === false
			? false
			: array_merge([$this->phpBinary, '-q', $this->cliPath . '/removespikes.php'], $parsedOptions);

		$result    = $command                               === false ? false : ($this->runProcess)($command, $environment);
		$succeeded = $result !== false && $result['status'] === 0;
		$output    = $result !== false ? $result['stdout'] . $result['stderr'] : 'Invalid removespikes options';
		$response  = $output . "\r\n" . ($succeeded ? $this->rrdOk : $this->rrdError);

		return new CustomCommandResult(
			handled: true,
			response: $response,
			logMessage: $response,
			succeeded: $succeeded,
		);
	}
}
