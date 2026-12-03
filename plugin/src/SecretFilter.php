<?php

declare(strict_types=1);

/*
 * glpi-chatbridge — Bidirectional Teams, Mattermost & Slack bridge for GLPI 11 & 12.
 * License: GPL-3.0-or-later
 */

namespace GlpiPlugin\Chatbridge;

/**
 * Filters credentials and GDPR/PII on inbound chat messages before writing to GLPI.
 *
 * Delegates to `GlpiPlugin\Documentaliste\SensitiveContentDetector` when `glpi-documentaliste`
 * is installed; otherwise uses a self-contained fallback detector/redactor.
 */
final class SecretFilter
{
    private const FALLBACK_PATTERNS = [
        'private_key'       => '/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|$)/s',
        'connection_string' => '/\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\/\s:@]+:[^\/\s@]{3,}@[^\s]+/i',
        'password'          => '/(?:\b(?:password|passwd|pwd|passphrase|mdp)|mot\s+de\s+passe)\s*[:=]\s*\S{4,}/iu',
        'api_token'         => '/(?:\bAKIA[0-9A-Z]{16}|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{40,}|\bglpat-[A-Za-z0-9_-]{20,}|\bxox[abpr]-[A-Za-z0-9-]{10,}|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|\bBearer\s+[A-Za-z0-9._~+\/-]{20,}=*|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/',
        'iban'              => '/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/',
    ];

    /**
     * @return array{detected: list<string>, text: string}
     */
    public function filter(string $text): array
    {
        if (class_exists(\GlpiPlugin\Documentaliste\SensitiveContentDetector::class)) {
            $detector = new \GlpiPlugin\Documentaliste\SensitiveContentDetector();
            $detected = $detector->detect($text);
            $redacted = method_exists($detector, 'redactDisallowed')
                ? $detector->redactDisallowed($text, [])
                : $detector->redact($text);

            return [
                'detected' => $detected,
                'text'     => $redacted,
            ];
        }

        $detected = [];
        $redacted = $text;

        foreach (self::FALLBACK_PATTERNS as $type => $pattern) {
            if (preg_match($pattern, $redacted) === 1) {
                $detected[] = $type;
                $replaced   = preg_replace($pattern, '[REDACTED:' . strtoupper($type) . ']', $redacted);
                if (is_string($replaced)) {
                    $redacted = $replaced;
                }
            }
        }

        return [
            'detected' => $detected,
            'text'     => $redacted,
        ];
    }
}
