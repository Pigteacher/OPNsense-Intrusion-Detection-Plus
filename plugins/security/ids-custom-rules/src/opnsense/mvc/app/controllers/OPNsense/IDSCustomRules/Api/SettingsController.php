<?php

namespace OPNsense\IDSCustomRules\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\IDSCustomRules\ManualRule;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'customrules';
    protected static $internalModelClass = '\OPNsense\IDSCustomRules\IDSCustomRules';

    public function getAction()
    {
        $model = $this->getModel();
        return [
            'enabled' => (string)$model->general->enabled,
            'fileData' => (string)$model->general->content,
            'manualData' => (string)$model->general->manual,
            'revision' => $model->revision()
        ];
    }

    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        // OPNsense escapes text in JSON responses to browser sessions.
        // Carry rule source and options as base64 so round trips preserve syntax.
        $fileData = $this->request->getPost('fileData');
        $manualData = $this->request->getPost('manualData');
        $enabled = $this->request->getPost('enabled');
        $saveFile = $fileData !== null || $enabled !== null;
        $rules = $saveFile ? self::decode($fileData) : '';
        if ($rules === false) {
            return ['result' => 'failed', 'message' => 'Rules must be UTF-8 text, at most 256 KiB.'];
        }
        if ($saveFile && (
            !in_array($enabled, ['0', '1'], true) || preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f]/', $rules)
        )) {
            return ['result' => 'failed', 'message' => 'Invalid enabled flag or control characters.'];
        }
        Config::getInstance()->lock();
        $model = $this->getModel();
        if ($this->request->getPost('revision') !== $model->revision()) {
            return ['result' => 'failed', 'message' => 'Settings changed in another session. Reload this page.'];
        }
        if ($manualData !== null) {
            try {
                $manual = self::decode($manualData);
                if ($manual === false) {
                    throw new \InvalidArgumentException('Manual rules must be UTF-8 data, at most 256 KiB.');
                }
                $model->general->manual = ManualRule::encodeList(json_decode($manual, true, 512, JSON_THROW_ON_ERROR));
            } catch (\InvalidArgumentException | \JsonException $error) {
                return ['result' => 'failed', 'message' => $error->getMessage()];
            }
        }
        if ($saveFile) {
            $rules = preg_replace('/^\xEF\xBB\xBF/', '', str_replace(["\r\n", "\r"], "\n", $rules));
            $model->general->enabled = $enabled;
            $model->general->content = base64_encode($rules);
        }
        $this->setSaveAuditMessage('Saved Suricata custom rules');
        $result = $this->save(true);
        $result['revision'] = $model->revision();
        $result['manualData'] = (string)$model->general->manual;
        return $result;
    }

    private static function decode($data): string|false
    {
        if (!is_string($data) || strlen($data) > 349528) {
            return false;
        }
        $text = base64_decode($data, true);
        if ($text === false || strlen($text) > 262144 || !preg_match('//u', $text)) {
            return false;
        }
        return $text;
    }
}
