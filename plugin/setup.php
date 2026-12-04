<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

use Glpi\Plugin\Hooks;
use GlpiPlugin\Chatbridge\Config as ChatbridgeConfig;

if (!defined('PLUGIN_CHATBRIDGE_VERSION')) {
    define('PLUGIN_CHATBRIDGE_VERSION', '0.2.0');
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Chatbridge\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $file = __DIR__ . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

function plugin_init_chatbridge(): void
{
    /** @var array<string, mixed> $PLUGIN_HOOKS */
    global $PLUGIN_HOOKS;

    // CSRF compliance for GLPI 11 (constant removed in GLPI 12 where Sec-Fetch-Site is built-in).
    if (defined(Hooks::class . '::CSRF_COMPLIANT')) {
        $PLUGIN_HOOKS[Hooks::CSRF_COMPLIANT]['chatbridge'] = true;
    }

    try {
        $PLUGIN_HOOKS[Hooks::CONFIG_PAGE]['chatbridge']    = 'front/config.php';
        $PLUGIN_HOOKS[Hooks::SECURED_CONFIGS]['chatbridge'] = ChatbridgeConfig::SECURED_KEYS;
    } catch (\Throwable) {
        // Fail-open: never break GLPI bootstrap.
    }
}

/**
 * @return array<string, mixed>
 */
function plugin_version_chatbridge(): array
{
    return [
        'name'         => 'Chatbridge',
        'version'      => PLUGIN_CHATBRIDGE_VERSION,
        'author'       => 'glpi-chatbridge contributors',
        'license'      => 'GPL-3.0-or-later',
        'homepage'     => 'https://github.com/0xNath/glpi-chatbridge',
        'requirements' => [
            'glpi' => [
                'min' => '11.0.0',
                'max' => '12.0.99',
            ],
            'php' => [
                'min' => '8.2.0',
            ],
        ],
    ];
}

function plugin_chatbridge_check_prerequisites(): bool
{
    return version_compare(PHP_VERSION, '8.2.0', '>=');
}

function plugin_chatbridge_check_config(): bool
{
    return true;
}
