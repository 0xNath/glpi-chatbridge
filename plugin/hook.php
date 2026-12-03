<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

use GlpiPlugin\Chatbridge\Config as ChatbridgeConfig;

function plugin_chatbridge_install(): bool
{
    /** @var DBmysql $DB */
    global $DB;

    $table     = 'glpi_plugin_chatbridge_bindings';
    $charset   = DBConnection::getDefaultCharset();
    $collation = DBConnection::getDefaultCollation();
    $sign      = DBConnection::getDefaultPrimaryKeySignOption();

    if (!$DB->tableExists($table)) {
        $DB->doQuery(
            <<<SQL
            CREATE TABLE `{$table}` (
                `id` int {$sign} NOT NULL AUTO_INCREMENT,
                `itemtype` varchar(100) NOT NULL DEFAULT 'Ticket',
                `items_id` int {$sign} NOT NULL DEFAULT '0',
                `entities_id` int {$sign} NOT NULL DEFAULT '0',
                `provider` varchar(32) NOT NULL,
                `channel_id` varchar(191) NOT NULL,
                `thread_id` varchar(191) NOT NULL DEFAULT '',
                `is_private` tinyint NOT NULL DEFAULT '0',
                `date_creation` timestamp NULL DEFAULT NULL,
                `date_mod` timestamp NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `binding` (`provider`, `channel_id`, `thread_id`),
                KEY `item` (`itemtype`, `items_id`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation} ROW_FORMAT=DYNAMIC
            SQL
        );
    }

    return true;
}

function plugin_chatbridge_uninstall(): bool
{
    $migration = new Migration(PLUGIN_CHATBRIDGE_VERSION);
    $migration->dropTable('glpi_plugin_chatbridge_bindings');
    $migration->executeMigration();

    Config::deleteConfigurationValues(ChatbridgeConfig::CONTEXT, array_keys(ChatbridgeConfig::defaults()));

    return true;
}
