<?php

namespace OPNsense\IDSCustomRules;

class IDSCustomRules extends \OPNsense\Base\BaseModel
{
    public function revision(): string
    {
        return hash('sha256', implode(':', [
            (string)$this->general->enabled,
            (string)$this->general->content,
            (string)$this->general->manual
        ]));
    }

    public function manualRules(): array
    {
        $encoded = (string)$this->general->manual;
        return $encoded === '' ? [] : json_decode(base64_decode($encoded, true), true, 512, JSON_THROW_ON_ERROR);
    }
}
