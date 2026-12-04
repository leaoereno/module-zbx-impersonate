<?php declare(strict_types=1);
/**
 * Impersonate - inicia a impersonacao (AJAX / layout.json).
 *
 * Autor: Rafael M. A. Leao Ereno - MALE
 */

namespace Modules\ZbxImpersonate\Actions;

use CController;
use CControllerResponseData;
use Modules\ZbxImpersonate\Helper\ImpersonateHelper;

class ImpersonateStart extends CController {

	protected function init(): void {
		// CSRF nativo do Zabbix (_csrf_token, gerado em ImpersonateList::
		// getAjaxCsrfTokens() e enviado pelo post() da view) - NAO chamar
		// disableCsrfValidation() aqui. POST + X-Requested-With (ver doAction())
		// continua como camada extra.
	}

	protected function checkInput(): bool {
		$ret = $this->validateInput([
			'userid'        => 'required|db users.userid',
			'reason'        => 'string',
			'submit_action' => 'string'
		]);

		// Endpoint layout.json precisa responder JSON tambem quando o input e invalido.
		if (!$ret) {
			$this->respond(false, 'Parametros invalidos.');
		}

		return $ret;
	}

	protected function checkPermissions(): bool {
		return $this->getUserType() == USER_TYPE_SUPER_ADMIN;
	}

	protected function doAction(): void {
		if (!\isRequestMethod('post') || !ImpersonateHelper::isAjaxRequest()) {
			$this->respond(false, 'Requisicao invalida: use POST via XMLHttpRequest.');

			return;
		}

		$module = \APP::ModuleManager()->getModule('zbx-impersonate');

		if ($module === null) {
			$this->respond(false, 'Modulo Impersonate nao esta carregado.');

			return;
		}

		$reason = trim((string) $this->getInput('reason', ''));

		if ((int) ImpersonateHelper::option('require_reason', 0) === 1 && $reason === '') {
			$this->respond(false, 'Informe o motivo da impersonacao (exigido pela politica do modulo).');

			return;
		}

		$result = ImpersonateHelper::start((int) $this->getInput('userid'), [
			'ttl'                   => (int) ImpersonateHelper::option('session_ttl', ImpersonateHelper::DEFAULT_TTL),
			'readonly'              => (int) ImpersonateHelper::option('readonly', 1) === 1,
			'block_super_admin'     => (int) ImpersonateHelper::option('block_super_admin_target', 1) === 1,
			'require_module_access' => (int) ImpersonateHelper::option('require_module_access', 1) === 1,
			'encrypt'               => (int) ImpersonateHelper::option('encrypt_origin_sessionid', 1) === 1,
			'moduleid'              => $module->getModuleId(),
			'reason'                => $reason
		]);

		if (!$result['success']) {
			$this->respond(false, (string) $result['error']);

			return;
		}

		$this->respond(true, '', [
			'redirect' => (new \CUrl('zabbix.php'))->setArgument('action', 'dashboard.view')->getUrl(),
			'target'   => (string) $result['target']['username']
		]);
	}

	private function respond(bool $success, string $error, array $extra = []): void {
		$this->setResponse(new CControllerResponseData([
			'payload' => ['success' => $success, 'error' => $error] + $extra
		]));
	}
}
