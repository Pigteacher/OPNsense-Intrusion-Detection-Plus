<?php

namespace OPNsense\IDSCustomRules\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    private function execute(string $action): array
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $revision = $this->request->getPost('revision');
        if (!is_string($revision) || !preg_match('/^[a-f0-9]{64}$/D', $revision)) {
            return ['result' => 'failed', 'message' => 'Save the rules before continuing.'];
        }
        $output = (new Backend())->configdpRun('idscustomrules ' . $action, [$revision]);
        $result = json_decode($output, true);
        return is_array($result) ? $result : [
            'result' => 'failed', 'message' => 'No valid backend response. Check the configd log.'
        ];
    }

    public function validateAction()
    {
        return $this->execute('validate');
    }

    public function applyAction()
    {
        return $this->execute('apply');
    }
}
