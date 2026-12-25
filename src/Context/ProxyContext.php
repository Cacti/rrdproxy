<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Context;

final class ProxyContext {
	/**
	 * @param array<string, mixed>      $config
	 * @param array<string, int|string> $status
	 * @param array<int|string, mixed>  $msrBuffer
	 */
	public function __construct(
		private array $config = [],
		private array $status = [],
		private array $msrBuffer = [],
	) {
		if ($this->config === []) {
			$this->config = self::defaultConfig();
		}

		if ($this->status === []) {
			$this->status = self::defaultStatus();
		}
	}

	/**
	 * @return array<string, mixed>
	 */
	public static function defaultConfig(string $version = '2.0.0'): array {
		return [
			'version'                   => $version,
			'name'                      => 'rrdp',
			'ip_version'                => 4,
			'address_4'                 => '0.0.0.0',
			'address_6'                 => '::',
			'port_client'               => 40301,
			'port_server'               => 40302,
			'port_admin'                => 40303,
			'max_admin_cnn'             => 5,
			'remote_cnn_timeout'        => 30,
			'logging_size_buffered'     => 10000,
			'logging_size_snmp'         => 10000,
			'logging_severity_buffered' => 5,
			'logging_severity_snmp'     => 5,
			'logging_severity_terminal' => 0,
			'logging_severity_console'  => 0,
			'logging_category_console'  => 'all',
			'logging_category_terminal' => 'all',
			'path_rra'                  => './rra',
			'path_rra_archive'          => './archive',
			'path_rrdtool'              => '/usr/bin/rrdtool',
			'path_rrdcached'            => '/usr/bin/rrdcached',
			'rrdcache_update_cycle'     => 600,
			'rrdcache_update_delay'     => 0,
			'rrdcache_life_cycle'       => 7200,
			'rrdcache_write_threads'    => 4,
			'enable_password'           => '',
			'remote_clients'            => [],
			'remote_proxies'            => [],
			'last_sync'                 => true,
		];
	}

	/**
	 * @return array<string, int|string>
	 */
	public static function defaultStatus(): array {
		return [
			'type'                    => 'status',
			'bytes_received'          => 0,
			'bytes_sent'              => 0,
			'queries_rrdtool_total'   => 0,
			'queries_rrdtool_valid'   => 0,
			'queries_rrdtool_invalid' => 0,
			'rrd_pipe_broken'         => 0,
			'status'                  => 'RUNNING',
		];
	}

	/**
	 * @param array<string, mixed>      $config
	 * @param array<string, int|string> $status
	 * @param array<int|string, mixed>  $msrBuffer
	 */
	public static function fromArrays(array $config, array $status = [], array $msrBuffer = []): self {
		return new self(
			array_merge(self::defaultConfig(), $config),
			array_merge(self::defaultStatus(), $status),
			$msrBuffer,
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	public function config(): array {
		return $this->config;
	}

	public function getConfig(string $key, mixed $default = null): mixed {
		return $this->config[$key] ?? $default;
	}

	public function setConfig(string $key, mixed $value): void {
		$this->config[$key] = $value;
	}

	/**
	 * @return array<string, int|string>
	 */
	public function status(): array {
		return $this->status;
	}

	public function resetChildStatus(): void {
		$this->status = self::defaultStatus();
	}

	public function incrementStatus(string $key, int $delta = 1): void {
		$current            = $this->status[$key] ?? 0;
		$this->status[$key] = (is_int($current) ? $current : 0) + $delta;
	}

	/**
	 * @return array<int|string, mixed>
	 */
	public function msrBuffer(): array {
		return $this->msrBuffer;
	}

	public function appendMsrEntry(mixed $entry): void {
		$this->msrBuffer[] = $entry;
	}

	public function clearMsrBuffer(): void {
		$this->msrBuffer = [];
	}
}
