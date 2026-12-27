<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Admin;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

final class AdminCliApplication {
	/** @var callable(string, AdminRequest): AdminResponse */
	private $transport;

	/**
	 * @param (callable(string, AdminRequest): AdminResponse)|null $transport
	 */
	public function __construct(?callable $transport = null) {
		$this->transport = $transport ?? static fn (string $socketPath, AdminRequest $request): AdminResponse => new UnixAdminClient($socketPath)->send($request);
	}

	/**
	 * @param list<string> $argv
	 *
	 * @return array{exitCode: int, stdout: string, stderr: string}
	 */
	public function run(array $argv): array {
		$socketPath = UnixAdminClient::DEFAULT_SOCKET_PATH;
		$json       = false;
		$parts      = [];

		$count = count($argv);
		for ($i = 1; $i < $count; $i++) {
			$arg = $argv[$i];

			if ($arg === '-h' || $arg === '--help') {
				return [
					'exitCode' => AdminResponse::EXIT_OK,
					'stdout'   => $this->usage(),
					'stderr'   => '',
				];
			}

			if ($arg === '--json') {
				$json = true;

				continue;
			}

			if (str_starts_with($arg, '--socket=')) {
				$socketPath = substr($arg, 9);

				continue;
			}

			if ($arg === '--socket') {
				if (!isset($argv[$i + 1])) {
					return $this->errorResult('Missing value for --socket.', $json);
				}

				$i++;
				$socketPath = $argv[$i];

				continue;
			}

			$parts[] = $arg;
		}

		$command = trim(implode(' ', $parts));
		if ($command === '') {
			return [
				'exitCode' => AdminResponse::EXIT_CRITICAL,
				'stdout'   => '',
				'stderr'   => $this->usage(),
			];
		}

		try {
			$response = ($this->transport)($socketPath, new AdminRequest($command));
		} catch (RuntimeException|InvalidArgumentException $e) {
			return $this->errorResult($e->getMessage(), $json);
		}

		if ($json) {
			return [
				'exitCode' => $response->exitCode,
				'stdout'   => $this->encodePrettyJson($response) . "\n",
				'stderr'   => '',
			];
		}

		if (!$response->ok) {
			$message = $response->error ?? 'Command failed.';

			return [
				'exitCode' => $response->exitCode,
				'stdout'   => '',
				'stderr'   => 'Error: ' . $message . "\n",
			];
		}

		return [
			'exitCode' => $response->exitCode,
			'stdout'   => $this->formatHuman($command, $response),
			'stderr'   => '',
		];
	}

	/**
	 * @return array{exitCode: int, stdout: string, stderr: string}
	 */
	private function errorResult(string $message, bool $json): array {
		if ($json) {
			$response = AdminResponse::error($message);

			return [
				'exitCode' => $response->exitCode,
				'stdout'   => $this->encodePrettyJson($response) . "\n",
				'stderr'   => '',
			];
		}

		return [
			'exitCode' => AdminResponse::EXIT_CRITICAL,
			'stdout'   => '',
			'stderr'   => 'Error: ' . $message . "\n",
		];
	}

	private function encodePrettyJson(AdminResponse $response): string {
		$payload = [
			'ok'        => $response->ok,
			'exit_code' => $response->exitCode,
			'data'      => $response->data,
		];

		if ($response->error !== null) {
			$payload['error'] = $response->error;
		}

		try {
			return json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
		} catch (JsonException $e) {
			throw new RuntimeException('Failed to format JSON output: ' . $e->getMessage(), 0, $e);
		}
	}

	private function formatHuman(string $command, AdminResponse $response): string {
		$normalized = strtolower($command);

		if ($normalized === 'health') {
			$label = match ($response->exitCode) {
				AdminResponse::EXIT_OK       => 'OK',
				AdminResponse::EXIT_DEGRADED => 'DEGRADED',
				default                      => 'CRITICAL',
			};
			$state = is_string($response->data['state'] ?? null) ? $response->data['state'] : 'UNKNOWN';

			return sprintf("%s - state=%s\n", $label, $state);
		}

		$lines = [];
		foreach ($response->data as $key => $value) {
			$lines[] = sprintf('%s: %s', $key, $this->stringifyValue($value));
		}

		if ($lines === []) {
			return "OK\n";
		}

		return implode("\n", $lines) . "\n";
	}

	private function stringifyValue(mixed $value): string {
		if (is_bool($value)) {
			return $value ? 'true' : 'false';
		}

		if (is_scalar($value)) {
			return (string) $value;
		}

		try {
			return json_encode($value, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			return '[unserializable]';
		}
	}

	private function usage(): string {
		return <<<TEXT
Usage: rrdproxy-cli [--socket <path>] [--json] <command>

Commands:
  status        Show runtime status, uptime and memory usage
  health        Nagios/systemd health check (0=OK, 1=Degraded, 2=Critical)
  metrics       Show internal proxy counters
  msr status    Show MSR buffer and sync state
  rra audit [--orphans] [--stale-days=<days>]  Scan RRA storage for stale files
  reload        Reload configuration and ACLs

TEXT;
	}
}
