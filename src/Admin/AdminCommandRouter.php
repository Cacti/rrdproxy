<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Admin;

use Cacti\RrdProxy\Context\ProxyContext;

final class AdminCommandRouter {
	/**
	 * @var array<string, callable(AdminRequest): AdminResponse>
	 */
	private array $handlers = [];

	/**
	 * @var array<string, string>
	 */
	private array $aliases = [];

	/**
	 * @param ProxyContext                                         $context
	 * @param int                                                  $startedAt
	 * @param (callable(): array{ok: bool, message?: string})|null $reloadCallback
	 * @param (callable(): array<string, mixed>)|null              $runtimeStatsProvider
	 *
	 * @return self
	 */
	public static function createDefault(
		ProxyContext $context,
		int $startedAt,
		?callable $reloadCallback = null,
		?callable $runtimeStatsProvider = null,
	): self {
		$router = new self();

		$router->register('status', static function () use ($context, $startedAt, $runtimeStatsProvider): AdminResponse {
			$config       = $context->config();
			$status       = $context->status();
			$runtimeStats = $runtimeStatsProvider !== null ? $runtimeStatsProvider() : [];
			$uptime       = max(0, time() - $startedAt);

			return AdminResponse::ok([
				'version'      => $config['version'] ?? '2.0.0',
				'name'         => $config['name'] ?? 'rrdp',
				'pid'          => getmypid() !== false ? getmypid() : 0,
				'uptime'       => $uptime,
				'memory_bytes' => memory_get_usage(true),
				'status'       => $status['status'] ?? 'UNKNOWN',
				'last_sync'    => (bool) ($config['last_sync'] ?? false),
				'runtime'      => $runtimeStats,
			]);
		});

		$router->register('health', static function () use ($context): AdminResponse {
			$config     = $context->config();
			$status     = $context->status();
			$state      = is_string($status['status'] ?? null) ? $status['status'] : 'UNKNOWN';
			$pipeBroken = is_int($status['rrd_pipe_broken'] ?? null) ? $status['rrd_pipe_broken'] : 0;
			$synced     = (bool) ($config['last_sync'] ?? false);

			if ($state !== 'RUNNING' || $pipeBroken > 0) {
				return AdminResponse::error(
					'Proxy unhealthy',
					AdminResponse::EXIT_CRITICAL,
					[
						'state'           => $state,
						'rrd_pipe_broken' => $pipeBroken,
						'synced'          => $synced,
					],
				);
			}

			if (!$synced) {
				return AdminResponse::ok(
					[
						'state'  => 'SYNCING',
						'synced' => false,
					],
					AdminResponse::EXIT_DEGRADED,
				);
			}

			return AdminResponse::ok([
				'state'  => $state,
				'synced' => true,
			]);
		});

		$router->register('metrics', static function () use ($context): AdminResponse {
			return AdminResponse::ok([
				'counters' => $context->status(),
			]);
		});
		$router->register('msr.status', static function () use ($context): AdminResponse {
			$config = $context->config();
			$buffer = $context->msrBuffer();

			return AdminResponse::ok([
				'last_sync'      => (bool) ($config['last_sync'] ?? false),
				'buffer_entries' => count($buffer),
				'buffer'         => $buffer,
			]);
		});

		$router->register('reload', static function () use ($reloadCallback): AdminResponse {
			if ($reloadCallback === null) {
				return AdminResponse::error('Reload handler is not configured.');
			}

			$result = $reloadCallback();

			if (!$result['ok']) {
				return AdminResponse::error($result['message'] ?? 'Configuration reload failed.');
			}

			return AdminResponse::ok([
				'reloaded' => true,
				'message'  => $result['message'] ?? 'Configuration reloaded.',
			]);
		});

		$router->register('rra.audit', static function (AdminRequest $request) use ($context): AdminResponse {
			$config  = $context->config();
			$rraPath = $config['path_rra'] ?? null;

			if (!is_string($rraPath) || $rraPath === '') {
				return AdminResponse::error('RRA path (path_rra) is not configured.');
			}

			$orphansOnly = false;
			$staleDays   = null;

			$tokens = preg_split('/\s+/', trim($request->command)) ?: [];
			foreach ($tokens as $token) {
				if ($token === '--orphans') {
					$orphansOnly = true;
				} elseif (str_starts_with($token, '--stale-days=')) {
					$days = substr($token, 13);
					if (ctype_digit($days)) {
						$staleDays = (int) $days;
					}
				}
			}

			try {
				$result = (new RraAuditor())->audit($rraPath, $orphansOnly, $staleDays);

				return AdminResponse::ok($result);
			} catch (\RuntimeException $e) {
				return AdminResponse::error($e->getMessage());
			}
		});

		// Aliases for classic CLI parity
		$router->registerAlias('show version', 'status');
		$router->registerAlias('show counters', 'metrics');
		$router->registerAlias('show msr', 'msr.status');
		$router->registerAlias('msr status', 'msr.status');

		return $router;
	}

	/**
	 * @param string                                $command
	 * @param callable(AdminRequest): AdminResponse $handler
	 *
	 * @return void
	 */
	public function register(string $command, callable $handler): void {
		$normalized                  = $this->normalizeCommand($command);
		$this->handlers[$normalized] = $handler;
	}

	public function registerAlias(string $alias, string $targetCommand): void {
		$this->aliases[$this->normalizeCommand($alias)] = $this->normalizeCommand($targetCommand);
	}

	public function dispatch(AdminRequest $request): AdminResponse {
		$commandParts = [];
		foreach (preg_split('/\s+/', trim($request->command)) ?: [] as $token) {
			if (str_starts_with($token, '-')) {
				break;
			}

			$commandParts[] = $token;
		}

		$normalized = $this->normalizeCommand(implode(' ', $commandParts));
		$resolved   = $this->aliases[$normalized] ?? $normalized;

		if (!isset($this->handlers[$resolved])) {
			return AdminResponse::error('Unknown admin command: ' . $request->command);
		}

		return ($this->handlers[$resolved])($request);
	}

	/**
	 * @return list<string>
	 */
	public function commands(): array {
		return array_keys($this->handlers);
	}

	private function normalizeCommand(string $command): string {
		$collapsed = preg_replace('/\s+/', ' ', trim($command));

		return strtolower($collapsed ?? trim($command));
	}
}
