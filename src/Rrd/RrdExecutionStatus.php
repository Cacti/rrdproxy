<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Rrd;

enum RrdExecutionStatus: string {
	case Valid           = 'valid';
	case Invalid         = 'invalid';
	case PipeUnavailable = 'pipe_unavailable';
	case PipeBroken      = 'pipe_broken';
}
