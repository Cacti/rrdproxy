<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Admin;

final readonly class PeerCredentialAuthorizer {
	/**
	 * @param list<int> $allowedUids
	 * @param list<int> $allowedGids
	 */
	public function __construct(
		private array $allowedUids = [0],
		private array $allowedGids = [],
	) {
	}

	/**
	 * @param string                                                     $username
	 * @param (callable(string): (array{uid: int, gid: int}|false))|null $userLookup
	 *
	 * @return self
	 */
	public static function forServiceUser(string $username = 'cacti', ?callable $userLookup = null): self {
		$uids = [0]; // root is always allowed
		$gids = [];

		$lookup = $userLookup ?? static function (string $name): array|false {
			if (!function_exists('posix_getpwnam')) {
				return false;
			}

			$info = posix_getpwnam($name);

			if (!is_array($info)) {
				return false;
			}

			return [
				'uid' => (int) $info['uid'],
				'gid' => (int) $info['gid'],
			];
		};

		$userInfo = $lookup($username);

		if ($userInfo !== false) {
			if (!in_array($userInfo['uid'], $uids, true)) {
				$uids[] = $userInfo['uid'];
			}
			$gids[] = $userInfo['gid'];
		}

		return new self($uids, $gids);
	}

	public function isAuthorized(int $uid, ?int $gid = null): bool {
		if ($uid < 0) {
			return false;
		}

		if (in_array($uid, $this->allowedUids, true)) {
			return true;
		}

		if ($gid !== null && $gid >= 0 && in_array($gid, $this->allowedGids, true)) {
			return true;
		}

		return false;
	}
}
