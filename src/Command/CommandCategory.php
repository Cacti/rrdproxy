<?php

declare(strict_types = 1);

namespace Cacti\RrdProxy\Command;

enum CommandCategory: string {
	case Rrdtool = 'rrdtool';
	case Control = 'control';
	case Custom  = 'custom';
	case Invalid = 'invalid';
}
