<?php

/*
 * Copyright 2021 Miha Kralj
 * Copyright (C) 2026 Bill Mcilhargey
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Speedtest\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    public function versionAction()
    {
        return $this->backendJson('speedtest version');
    }

    public function providerlistAction()
    {
        return $this->backendJson('speedtest providers');
    }

    public function aboutAction()
    {
        return $this->backendJson('speedtest about');
    }

    public function serverlistAction($provider = null)
    {
        if ($provider === null) {
            return $this->backendJson('speedtest serverlist');
        }
        $provider = strtolower(trim((string)$provider));
        if ($provider !== 'all' && !$this->isProviderToken($provider)) {
            return ['error' => sprintf(gettext('%s is not a valid provider'), $provider)];
        }
        return $this->backendJson('speedtest serverlist-provider', [$provider]);
    }

    public function runAction($provider = null, $server = null)
    {
        if (!$this->request->isPost()) {
            return $this->postRequired();
        }
        if ($provider === null) {
            return $this->backendJson(
                'speedtest run-provider',
                ['auto', 'auto'],
                300
            );
        }
        $provider = strtolower(trim((string)$provider));
        $server = $server === null ? 'auto' : trim((string)$server);
        if (preg_match('/^\d+$/', $provider) && $server === 'auto') {
            $server = $provider;
            $provider = 'ookla';
        }
        if ($provider !== 'auto' && !$this->isProviderToken($provider)) {
            return ['error' => sprintf(gettext('%s is not a valid provider'), $provider)];
        }
        if ($server === '') {
            $server = 'auto';
        }
        if (!preg_match('/^[0-9a-z_.:-]+$/i', $server)) {
            return ['error' => gettext('The selected server token is invalid')];
        }
        return $this->backendJson(
            'speedtest run-provider',
            [$provider, $server],
            300
        );
    }

    private function isProviderToken(string $provider): bool
    {
        return preg_match('/^[a-z][a-z0-9_-]{0,31}$/', $provider) === 1;
    }

    private function postRequired(): array
    {
        $this->response->setStatusCode(405);
        $this->response->setHeader('Allow', 'POST');
        return ['error' => gettext('A POST request is required')];
    }

    public function showstatAction()
    {
        return $this->backendJson('speedtest showstat');
    }

    public function statAction()
    {
        return $this->showstatAction();
    }

    public function showlogAction()
    {
        return $this->backendJson('speedtest showlog');
    }

    public function resultsAction($limit = 1000)
    {
        $limit = (int)$limit;
        if ($limit < 1 || $limit > 10000) {
            return ['error' => gettext('Result limit must be between 1 and 10000')];
        }
        return $this->backendJson('speedtest results', [$limit]);
    }

    public function progressAction()
    {
        return $this->backendJson('speedtest progress', [], 10);
    }

    public function showrecentAction()
    {
        return $this->backendJson('speedtest showrecent');
    }

    public function deletelogAction()
    {
        if (!$this->request->isPost()) {
            return $this->postRequired();
        }
        return $this->backendJson('speedtest deletelog');
    }

    public function installhttpAction()
    {
        return $this->installsocketAction();
    }

    public function installsocketAction()
    {
        if (!$this->request->isPost()) {
            return $this->postRequired();
        }
        return $this->backendJson('speedtest install-socket', [], 300);
    }

    public function installproviderAction($provider)
    {
        if (!$this->request->isPost()) {
            return $this->postRequired();
        }
        $provider = strtolower(trim((string)$provider));
        $dependency = $this->providerDependency($provider);
        if ($dependency === null || empty($dependency['installRequired'])) {
            return ['error' => gettext('Enable the provider before installing its required dependency.')];
        }
        return $this->backendJson(
            'speedtest install-provider',
            [$dependency['installProvider']],
            300
        );
    }

    public function removeproviderAction($provider)
    {
        if (!$this->request->isPost()) {
            return $this->postRequired();
        }
        $provider = strtolower(trim((string)$provider));
        $dependency = $this->providerDependency($provider);
        if ($dependency === null || empty($dependency['removeAllowed'])) {
            return ['error' => gettext('Disable the provider before removing an unused, Speedtest-installed dependency.')];
        }
        return $this->backendJson(
            'speedtest remove-provider',
            ['remove-' . $dependency['installProvider']],
            300
        );
    }

    private function providerDependency(string $provider): ?array
    {
        if (!$this->isProviderToken($provider)) {
            return null;
        }
        $payload = $this->backendJson('speedtest providers');
        if (!is_array($payload) || !isset($payload['providers'])) {
            return null;
        }
        foreach (($payload['providers'] ?? []) as $status) {
            if (
                strtolower((string)($status['id'] ?? '')) === $provider &&
                !empty($status['dependency']['installProvider'])
            ) {
                return $status['dependency'];
            }
        }
        return null;
    }

    private function backendJson(string $action, array $parameters = [], int $timeout = 30)
    {
        $backend = new Backend();
        $output = empty($parameters)
            ? $backend->configdRun($action, false, $timeout)
            : $backend->configdpRun($action, $parameters, false, $timeout);
        $payload = json_decode(trim($output), true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            $this->response->setStatusCode(502, 'Bad Gateway');
            return ['error' => gettext('Speedtest backend returned an invalid response')];
        }
        return $payload;
    }

}
