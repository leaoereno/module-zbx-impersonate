<?php declare(strict_types=1);
/**
 * Impersonate - libera o modulo nas roles que ainda nao o enxergam (AJAX / layout.json).
 *
 * Autor: Rafael M. A. Leao Ereno - MALE
 */

namespace Modules\ZbxImpersonate\Actions;

use CController;
use CControllerResponseData;
use Modules\ZbxImpersonate\Helper\ImpersonateHelper;

class ImpersonateGrant extends CController {

	protected function init(): void {
		// CSRF nativo do Zabbix (_csrf_token, gerado em ImpersonateList::
		// getAjaxCsrfTokens() e enviado pelo post() da view) - NAO chamar
		// disableCsrfValidation() aqui. POST + X-Requested-With (ver doAction())
		// continua como camada extra.
	}

	protected function checkInput(): bool {
		$ret = $this->validateInput([
			'dry_run'        => 'in 0,1',
			'submit_action'  => 'string',
			'grant_roleids'  => 'string',
			'revoke_roleids' => 'string'
		]);

		if (!$ret) {
			$this->respond(['success' => false, 'error' => 'Parametros invalidos.']);
		}

		return $ret;
	}

	protected function checkPermissions(): bool {
		return $this->getUserType() == USER_TYPE_SUPER_ADMIN;
	}

	protected function doAction(): void {
		if (!\isRequestMethod('post') || !ImpersonateHelper::isAjaxRequest()) {
			$this->respond(['success' => false, 'error' => 'Requisicao invalida: use POST via XMLHttpRequest.']);

			return;
		}

		// Nunca durante uma impersonacao ativa: a sessao corrente nao e a do
		// Super Admin de verdade, e alterar roles nesse estado seria registrado
		// em nome do usuario alvo no audit log.
		if (ImpersonateHelper::isImpersonating()) {
			$this->respond([
				'success' => false,
				'error'   => 'Encerre a impersonacao ativa antes de alterar permissoes de role.'
			]);

			return;
		}

		$module = \APP::ModuleManager()->getModule('zbx-impersonate');

		if ($module === null) {
			$this->respond(['success' => false, 'error' => 'Modulo Impersonate nao esta carregado.']);

			return;
		}

		$moduleid = $module->getModuleId();
		$submit_action = (string) $this->getInput('submit_action', '');

		if ($submit_action === 'list') {
			$this->doList($moduleid);

			return;
		}

		if ($submit_action === 'apply') {
			$this->doApply($moduleid);

			return;
		}

		// Default (submit_action 'preview'/'grant', ou vazio): comportamento
		// original do botao "Liberar o modulo nas roles que precisam" - concede em
		// TODAS as roles que ainda nao tem acesso, sem selecao.
		$this->doGrantAll($moduleid);
	}

	/**
	 * submit_action=list: roles + status atual de acesso, para a tela de gestao
	 * granular (grant/revoke por role).
	 */
	private function doList(string $moduleid): void {
		$result = ImpersonateHelper::listRolesModuleAccess($moduleid);

		if ($result['error'] !== '') {
			$this->respond(['success' => false, 'error' => $result['error']]);

			return;
		}

		$this->respond([
			'success'        => true,
			'error'          => '',
			'roles'          => $result['roles'],
			// Para o front desabilitar a checkbox da propria role atual - revoga-la
			// ocultaria o modulo para quem esta usando a tela agora mesmo.
			'current_roleid' => (string) (\CWebUser::$data['roleid'] ?? '')
		]);
	}

	/**
	 * submit_action=apply: aplica (ou, com dry_run=1, so simula) grant/revoke nas
	 * roles explicitamente selecionadas pelo Super Admin na tela de gestao.
	 */
	private function doApply(string $moduleid): void {
		$dry_run = (int) $this->getInput('dry_run', 0) === 1;
		$grant_roleids = $this->sanitizeRoleIds((string) $this->getInput('grant_roleids', '[]'));
		$revoke_roleids = $this->sanitizeRoleIds((string) $this->getInput('revoke_roleids', '[]'));

		$result = ImpersonateHelper::applyModuleAccessChanges($moduleid, $grant_roleids, $revoke_roleids, $dry_run);

		if ($result['error'] !== '') {
			$this->respond(['success' => false, 'error' => $result['error']]);

			return;
		}

		$this->respond([
			'success'      => true,
			'error'        => '',
			'dry_run'      => $dry_run,
			'would_grant'  => array_column($result['would_grant'], 'name'),
			'would_revoke' => array_column($result['would_revoke'], 'name'),
			'granted'      => $result['granted'],
			'revoked'      => $result['revoked'],
			'already'      => $result['already'],
			'readonly'     => $result['readonly'],
			'blocked_self' => $result['blocked_self'],
			'failed'       => $result['failed']
		]);
	}

	/**
	 * Comportamento original (pre-gestao granular): concede em todas as roles sem
	 * acesso, de uma vez. dry_run=1 so devolve QUAIS roles seriam alteradas, para
	 * o front confirmar nominalmente antes de mexer em permissoes.
	 */
	private function doGrantAll(string $moduleid): void {
		$dry_run = (int) $this->getInput('dry_run', 0) === 1;

		$result = ImpersonateHelper::grantModuleAccessToAllRoles($moduleid, [], $dry_run);

		if ($result['error'] !== '') {
			$this->respond(['success' => false, 'error' => $result['error']]);

			return;
		}

		$this->respond([
			'success'     => true,
			'error'       => '',
			'dry_run'     => $dry_run,
			'would_grant' => array_column($result['would_grant'], 'name'),
			'granted'     => $result['granted'],
			'already'     => $result['already'],
			'readonly'    => $result['readonly'],
			'failed'      => $result['failed']
		]);
	}

	/**
	 * Decodifica o JSON de roleids que o front manda (ex.: '["5","7"]') e descarta
	 * qualquer coisa que nao seja um id numerico positivo - nunca confiar no body
	 * do POST para montar o array passado a API::Role().
	 *
	 * @return string[]
	 */
	private function sanitizeRoleIds(string $json): array {
		$decoded = json_decode($json, true);

		if (!is_array($decoded)) {
			return [];
		}

		$out = [];

		foreach ($decoded as $value) {
			$roleid = (string) (int) $value;

			if ($roleid !== '0' && !in_array($roleid, $out, true)) {
				$out[] = $roleid;
			}
		}

		return $out;
	}

	private function respond(array $payload): void {
		$this->setResponse(new CControllerResponseData(['payload' => $payload]));
	}
}
