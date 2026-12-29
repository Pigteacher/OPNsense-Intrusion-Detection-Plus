<?php

namespace OPNsense\IDSCustomRules;

use InvalidArgumentException;

final class ManualRule
{
    public static function encodeList($input): string
    {
        if (!is_array($input) || !array_is_list($input) || count($input) > 1000) {
            throw new InvalidArgumentException('Expected a list of up to 1,000 manual rules.');
        }
        $rules = [];
        $seen = [];
        foreach ($input as $index => $rule) {
            try {
                $rule = self::normalize($rule);
                if (isset($seen[$rule['sid']])) {
                    throw new InvalidArgumentException('Duplicate SID ' . $rule['sid'] . '.');
                }
            } catch (InvalidArgumentException $error) {
                throw new InvalidArgumentException('Manual rule ' . ($index + 1) . ': ' . $error->getMessage());
            }
            $seen[$rule['sid']] = true;
            $rules[] = $rule;
        }
        $json = json_encode($rules, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (strlen($json) > 262144) {
            throw new InvalidArgumentException('Saved manual rules exceed 256 KiB.');
        }
        return $rules === [] ? '' : base64_encode($json);
    }

    private static function normalize($input): array
    {
        if (!is_array($input)) {
            throw new InvalidArgumentException('Invalid rule fields.');
        }
        $rule = [];
        $limits = [
            'enabled' => 1, 'action' => 16, 'protocol' => 64, 'source' => 1024, 'sourcePort' => 1024,
            'direction' => 2, 'destination' => 1024, 'destinationPort' => 1024,
            'message' => 256, 'sid' => 10, 'rev' => 10, 'options' => 8192
        ];
        foreach ($limits as $key => $limit) {
            $value = $input[$key] ?? null;
            if (
                !is_string($value) || strlen($value) > $limit || !preg_match('//u', $value) ||
                preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $value)
            ) {
                throw new InvalidArgumentException('Invalid or too long: ' . $key . '.');
            }
            $rule[$key] = trim($value);
        }
        if (
            !in_array($rule['enabled'], ['0', '1'], true) ||
            !in_array($rule['action'], ['alert', 'drop', 'pass', 'reject', 'rejectsrc', 'rejectdst', 'rejectboth'], true) ||
            !in_array($rule['direction'], ['->', '<>', '=>'], true) ||
            !preg_match('/\A[a-z0-9_-]+(?::[a-z0-9_.-]+)?\z/', $rule['protocol'])
        ) {
            throw new InvalidArgumentException('Invalid action, protocol, direction or enabled flag.');
        }
        foreach (['source', 'sourcePort', 'destination', 'destinationPort'] as $key) {
            if (!preg_match('/\A[a-zA-Z0-9_.,:$!\/\[\] \t-]+\z/', $rule[$key])) {
                throw new InvalidArgumentException('Invalid address or port expression: ' . $key . '.');
            }
            $rule[$key] = str_replace([" ", "\t"], '', $rule[$key]);
        }
        foreach (['sid', 'rev'] as $key) {
            if (!ctype_digit($rule[$key]) || $rule[$key] < 1 || $rule[$key] > 4294967295) {
                throw new InvalidArgumentException(strtoupper($key) . ' must be in 1..4294967295.');
            }
            $rule[$key] = (string)(int)$rule[$key];
        }
        if ($rule['message'] === '' || preg_match('/[\r\n\t]/', $rule['message'])) {
            throw new InvalidArgumentException('Enter a description on one line.');
        }
        $options = self::options($rule['options']);
        $header = implode(' ', array_intersect_key($rule, array_flip([
            'action', 'protocol', 'source', 'sourcePort', 'direction', 'destination', 'destinationPort'
        ])));
        $message = addcslashes($rule['message'], "\\\";");
        $rule['signature'] = sprintf(
            '%s (msg:"%s"; %ssid:%s; rev:%s;)',
            $header,
            $message,
            $options === '' ? '' : $options . ' ',
            $rule['sid'],
            $rule['rev']
        );
        return $rule;
    }

    private static function options(string $text): string
    {
        $parts = [];
        $part = '';
        $quoted = false;
        $escaped = false;
        foreach (str_split($text) as $char) {
            if ($char === "\r" || $char === "\n") {
                if ($quoted || $escaped || trim($part) !== '') {
                    throw new InvalidArgumentException('End each option with a semicolon before starting a new line.');
                }
                continue;
            }
            if (!$quoted && !$escaped && $char === ';') {
                $part = trim($part);
                if (!preg_match('/\A([a-zA-Z0-9_.-]+)(?:\s*:.*)?\z/', $part, $match)) {
                    throw new InvalidArgumentException('Enter valid Suricata option names separated by semicolons.');
                }
                if (in_array(strtolower($match[1]), ['sid', 'rev', 'msg', 'gid'], true)) {
                    throw new InvalidArgumentException('Use the SID, revision and description fields for rule metadata.');
                }
                $parts[] = $part . ';';
                $part = '';
                continue;
            }
            $part .= $char;
            if ($escaped) {
                $escaped = false;
            } elseif ($char === '\\') {
                $escaped = true;
            } elseif ($char === '"') {
                $quoted = !$quoted;
            }
        }
        if ($quoted || $escaped || trim($part) !== '') {
            throw new InvalidArgumentException('Close quotes and end each option with a semicolon.');
        }
        return implode(' ', $parts);
    }
}
