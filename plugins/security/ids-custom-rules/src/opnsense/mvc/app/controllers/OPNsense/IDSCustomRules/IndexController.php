<?php

namespace OPNsense\IDSCustomRules;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/IDSCustomRules/index');
    }
}
